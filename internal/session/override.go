package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/persistence"
)

const (
	OverridePBKDF2Iterations = 600000
	MinOverridePassphraseLen = 8
	DefaultOverrideTTL       = 15 * time.Minute
	MaxOverrideTTL           = 60 * time.Minute
)

var (
	ErrOverrideInvalid        = errors.New("human override token is invalid")
	ErrOverrideExpired        = errors.New("human override token has expired")
	ErrOverrideRevoked        = errors.New("human override token has been revoked")
	ErrOverrideAuthMismatch   = errors.New("human override token does not match current override_auth.json")
	ErrOverrideActionMismatch = errors.New("human override action mismatch")

	validOverrideID      = regexp.MustCompile(`^ovr_[0-9a-f]{16}$`)
	errPasswdUIDNotFound = errors.New("uid not found in passwd database")
)

func parseDarwinDSCacheDir(out string) (string, error) {
	for _, rawLine := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "dir:") {
			continue
		}
		dir := strings.TrimSpace(strings.TrimPrefix(line, "dir:"))
		if dir == "" || !strings.HasPrefix(dir, "/") {
			return "", fmt.Errorf("dscacheutil returned invalid home dir %q", dir)
		}
		return dir, nil
	}
	return "", errors.New("dscacheutil output missing dir entry")
}

func resolveDarwinHomeDir(uid int) (string, error) {
	if uid < 0 {
		return "", fmt.Errorf("invalid darwin uid %d", uid)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-q", "user", "-a", "uid", strconv.Itoa(uid))
	cmd.Env = []string{"LC_ALL=C"}
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("dscacheutil failed: %w (%s)", err, strings.TrimSpace(errB.String()))
	}
	return parseDarwinDSCacheDir(outB.String())
}

func parsePasswdHomeByUID(r io.Reader, uid int) (string, error) {
	if uid < 0 {
		return "", fmt.Errorf("invalid unix uid %d", uid)
	}
	uidStr := strconv.Itoa(uid)
	rd := bufio.NewReader(r)
	for {
		line, err := rd.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read passwd database: %w", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && trimmed[0] != '#' && strings.Count(trimmed, ":") >= 6 {
			parts := strings.SplitN(trimmed, ":", 7)
			if len(parts) == 7 && parts[0] != "" && parts[0][0] != '+' && parts[0][0] != '-' && parts[2] == uidStr {
				if _, uidErr := strconv.Atoi(parts[2]); uidErr == nil {
					if _, gidErr := strconv.Atoi(parts[3]); gidErr == nil {
						home := strings.TrimSpace(parts[5])
						if home == "" || !strings.HasPrefix(home, "/") {
							return "", fmt.Errorf("passwd entry for uid %d has invalid home directory %q", uid, parts[5])
						}
						return home, nil
					}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return "", fmt.Errorf("%w: uid %d", errPasswdUIDNotFound, uid)
}

func lookupPasswdHomeByUID(passwdPath string, uid int) (string, error) {
	if uid < 0 {
		return "", fmt.Errorf("invalid unix uid %d", uid)
	}
	f, err := os.Open(passwdPath)
	if err != nil {
		return "", fmt.Errorf("open passwd file %s: %w", passwdPath, err)
	}
	defer f.Close()
	return parsePasswdHomeByUID(f, uid)
}

func resolveUnixGetentHomeDir(uid int) (string, error) {
	if uid < 0 {
		return "", fmt.Errorf("invalid unix uid %d", uid)
	}
	var getentBin string
	for _, candidate := range []string{"/usr/bin/getent", "/bin/getent"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			getentBin = candidate
			break
		}
	}
	if getentBin == "" {
		return "", errors.New("getent binary not found in /usr/bin or /bin")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, getentBin, "passwd", strconv.Itoa(uid))
	cmd.Env = []string{"LC_ALL=C"}
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("getent passwd %d failed: %w (%s)", uid, err, strings.TrimSpace(errB.String()))
	}
	return parsePasswdHomeByUID(bytes.NewReader(outB.Bytes()), uid)
}

// resolveUnixAccountHomeDirWith resolves a Unix account home directory directly from passwdPath
// and optionally NSS via getentLookup when the UID is absent from passwdPath.
// Never uses os/user.Current() or os/user.LookupId() (both fall back to $HOME/$USER under
// CGO_ENABLED=0 or -tags osusergo when the effective UID is unmapped in /etc/passwd).
func resolveUnixAccountHomeDirWith(passwdPath string, uid int, getentLookup func(int) (string, error)) (string, error) {
	if uid < 0 {
		return "", fmt.Errorf("invalid unix uid %d", uid)
	}
	home, err := lookupPasswdHomeByUID(passwdPath, uid)
	if err == nil {
		return home, nil
	}
	if (errors.Is(err, errPasswdUIDNotFound) || errors.Is(err, os.ErrNotExist)) && getentLookup != nil {
		ghome, gerr := getentLookup(uid)
		if gerr != nil {
			return "", fmt.Errorf("resolve unix account home for uid %d (passwd: %v; getent: %w)", uid, err, gerr)
		}
		ghome = strings.TrimSpace(ghome)
		if ghome == "" || !strings.HasPrefix(ghome, "/") {
			return "", fmt.Errorf("getent returned invalid home directory %q for uid %d", ghome, uid)
		}
		return ghome, nil
	}
	return "", fmt.Errorf("resolve unix account home for uid %d: %w", uid, err)
}

func resolveUnixAccountHomeDir(uid int) (string, error) {
	return resolveUnixAccountHomeDirWith("/etc/passwd", uid, resolveUnixGetentHomeDir)
}

func resolveWindowsHomeDir() (string, error) {
	// On Windows, Go's os/user.Current() queries OpenCurrentProcessToken + GetUserProfileDirectoryW
	// directly via Win32 even with CGO_ENABLED=0 and never reads HOME/USERPROFILE/APPDATA.
	u, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("resolve Windows OS user home directory: %w", err)
	}
	home := strings.TrimSpace(u.HomeDir)
	if home == "" || !filepath.IsAbs(home) {
		return "", fmt.Errorf("resolved Windows OS user home directory %q is empty or not absolute", home)
	}
	return home, nil
}

func isAbsPathForOS(goos, path string) bool {
	if goos == runtime.GOOS {
		return filepath.IsAbs(path)
	}
	if goos == "windows" {
		if len(path) >= 3 && ((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) && path[1] == ':' && (path[2] == '\\' || path[2] == '/') {
			return true
		}
		if strings.HasPrefix(path, `\\`) && len(path) > 2 && strings.Contains(path[2:], `\`) {
			return true
		}
		return false
	}
	return strings.HasPrefix(path, "/")
}

func resolveOSHomeDirForPlatform(
	goos string,
	getUID func() int,
	darwinHome func(int) (string, error),
	windowsHome func() (string, error),
	unixHome func(int) (string, error),
) (string, error) {
	switch goos {
	case "darwin":
		home, err := darwinHome(getUID())
		if err != nil {
			return "", fmt.Errorf("resolve OS user home directory: %w", err)
		}
		home = strings.TrimSpace(home)
		if home == "" || !strings.HasPrefix(home, "/") {
			return "", fmt.Errorf("resolved OS user home directory %q is empty or not absolute", home)
		}
		return home, nil
	case "windows":
		home, err := windowsHome()
		if err != nil {
			return "", fmt.Errorf("resolve OS user home directory: %w", err)
		}
		home = strings.TrimSpace(home)
		if home == "" || !isAbsPathForOS(goos, home) {
			return "", fmt.Errorf("resolved OS user home directory %q is empty or not absolute", home)
		}
		return home, nil
	default:
		home, err := unixHome(getUID())
		if err != nil {
			return "", fmt.Errorf("resolve OS user home directory: %w", err)
		}
		home = strings.TrimSpace(home)
		if home == "" || !strings.HasPrefix(home, "/") {
			return "", fmt.Errorf("resolved OS user home directory %q is empty or not absolute", home)
		}
		return home, nil
	}
}

func resolveOSHomeDir() (string, error) {
	return resolveOSHomeDirForPlatform(
		runtime.GOOS,
		os.Getuid,
		resolveDarwinHomeDir,
		resolveWindowsHomeDir,
		resolveUnixAccountHomeDir,
	)
}

// DefaultOverrideAuthPath returns the environment-independent OS-homed path for override_auth.json.
// Never reads HOME, XDG_CONFIG_HOME, APPDATA, USERPROFILE, or CROSSVERIFY_* environment variables.
func DefaultOverrideAuthPath() (string, error) {
	homeDir, err := resolveOSHomeDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(homeDir, "AppData", "Roaming", "crossverify", "override_auth.json"), nil
	}
	return filepath.Join(homeDir, ".config", "crossverify", "override_auth.json"), nil
}

func isValidHexLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isValidGitHexOID(s string) bool {
	return isValidHexLen(s, 40) || isValidHexLen(s, 64)
}

func isAllZeroHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func isValidNonZeroGitHexOID(s string) bool {
	return isValidGitHexOID(s) && !isAllZeroHex(s)
}

// IsValidCanonicalGitRef reports whether ref is a valid canonical Git ref under "refs/"
// (never "(delete)", HEAD, unqualified names, or invalid ref syntax).
func IsValidCanonicalGitRef(ref string) bool {
	if ref == "(delete)" || !strings.HasPrefix(ref, "refs/") || len(ref) <= len("refs/") {
		return false
	}
	if strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.HasSuffix(ref, ".lock") {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") ||
		strings.Contains(ref, "/.") || strings.Contains(ref, ".lock/") {
		return false
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f {
			return false
		}
		switch r {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	return true
}

// ComputeOverrideAuthFingerprint computes sha256(SaltHex + ":" + HashHex).
func ComputeOverrideAuthFingerprint(auth *persistence.HumanOverrideAuth) string {
	if auth == nil {
		return ""
	}
	material := strings.ToLower(strings.TrimSpace(auth.SaltHex)) + ":" + strings.ToLower(strings.TrimSpace(auth.HashHex))
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

func validateOverridePassphrase(passphrase string) error {
	if len(passphrase) < MinOverridePassphraseLen || strings.TrimSpace(passphrase) == "" {
		return fmt.Errorf("override passphrase must be at least %d characters and non-blank", MinOverridePassphraseLen)
	}
	return nil
}

func buildOverrideAuthRecord(passphrase string, now time.Time) ([]byte, error) {
	if err := validateOverridePassphrase(passphrase); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate override salt: %w", err)
	}
	hash, err := pbkdf2.Key(sha256.New, passphrase, salt, OverridePBKDF2Iterations, 32)
	if err != nil {
		return nil, fmt.Errorf("derive pbkdf2 key: %w", err)
	}
	rec := persistence.HumanOverrideAuth{
		SchemaVersion: persistence.CurrentOverrideAuthSchemaVersion,
		Algorithm:     "pbkdf2-sha256",
		Iterations:    OverridePBKDF2Iterations,
		SaltHex:       hex.EncodeToString(salt),
		HashHex:       hex.EncodeToString(hash),
		UpdatedAt:     now.UTC(),
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal override auth: %w", err)
	}
	return append(data, '\n'), nil
}

var overrideAuthLocks = NewKeyedMutex()

func overrideAuthLockKey(authPath string) string {
	cleaned := filepath.Clean(strings.TrimSpace(authPath))
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	if runtime.GOOS == "windows" {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

func overrideAuthLockPath(authPath string) string {
	return filepath.Join(filepath.Dir(strings.TrimSpace(authPath)), "override_auth.lock")
}

func withOverrideAuthWriteLock(authPath string, fn func() error) error {
	trimmed := strings.TrimSpace(authPath)
	if trimmed == "" {
		return errors.New("override auth path is empty")
	}
	unlock := overrideAuthLocks.Lock(overrideAuthLockKey(trimmed))
	defer unlock()

	if err := os.MkdirAll(filepath.Dir(trimmed), 0o700); err != nil {
		return fmt.Errorf("create override auth dir: %w", err)
	}
	fl, err := acquireFileLock(overrideAuthLockPath(trimmed))
	if err != nil {
		return err
	}
	defer func() {
		_ = fl.Unlock()
	}()
	return fn()
}

func withOverrideAuthReadLock(authPath string, fn func() error) error {
	trimmed := strings.TrimSpace(authPath)
	if trimmed == "" {
		return errors.New("override auth path is empty")
	}
	unlock := overrideAuthLocks.Lock(overrideAuthLockKey(trimmed))
	defer unlock()

	fi, err := os.Lstat(trimmed)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink at override auth path %s", trimmed)
	}

	lockPath := overrideAuthLockPath(trimmed)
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

func checkOverrideAuthCreateTarget(authPath string) error {
	fi, err := os.Lstat(authPath)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing symlink at override auth path %s", os.ErrExist, authPath)
		}
		return fmt.Errorf("%w: override auth already initialized at %s (use --rotate to change passphrase)", os.ErrExist, authPath)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat override auth %s: %w", authPath, err)
	}
	return nil
}

// InitHumanOverrideAuth initializes override_auth.json atomically and refuses to overwrite if it exists.
func InitHumanOverrideAuth(authPath, passphrase string, now time.Time) error {
	if strings.TrimSpace(authPath) == "" {
		return errors.New("override auth path is empty")
	}
	if err := checkOverrideAuthCreateTarget(authPath); err != nil {
		return err
	}
	data, err := buildOverrideAuthRecord(passphrase, now)
	if err != nil {
		return err
	}
	return withOverrideAuthWriteLock(authPath, func() error {
		if err := checkOverrideAuthCreateTarget(authPath); err != nil {
			return err
		}
		if err := writeAtomicFileNoReplace(authPath, data); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: override auth already initialized at %s (use --rotate to change passphrase)", os.ErrExist, authPath)
			}
			return fmt.Errorf("create override auth %s: %w", authPath, err)
		}
		return nil
	})
}

func loadAndValidateOverrideAuth(authPath string) (*persistence.HumanOverrideAuth, []byte, []byte, error) {
	if strings.TrimSpace(authPath) == "" {
		return nil, nil, nil, errors.New("override auth path is empty")
	}
	raw, err := os.ReadFile(authPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read override auth %s: %w", authPath, err)
	}
	var auth persistence.HumanOverrideAuth
	if err := json.Unmarshal(raw, &auth); err != nil {
		return nil, nil, nil, fmt.Errorf("parse override auth %s: %w", authPath, err)
	}
	if auth.SchemaVersion != persistence.CurrentOverrideAuthSchemaVersion {
		return nil, nil, nil, fmt.Errorf("unsupported override auth schema_version %d", auth.SchemaVersion)
	}
	if auth.Algorithm != "pbkdf2-sha256" {
		return nil, nil, nil, fmt.Errorf("unsupported override auth algorithm %q", auth.Algorithm)
	}
	if auth.Iterations < OverridePBKDF2Iterations {
		return nil, nil, nil, fmt.Errorf("override auth iterations %d below minimum %d", auth.Iterations, OverridePBKDF2Iterations)
	}
	if !isValidHexLen(auth.SaltHex, 64) || !isValidHexLen(auth.HashHex, 64) {
		return nil, nil, nil, errors.New("override auth salt_hex or hash_hex invalid")
	}
	salt, err := hex.DecodeString(auth.SaltHex)
	if err != nil || len(salt) != 32 {
		return nil, nil, nil, errors.New("override auth salt_hex decode failed")
	}
	hash, err := hex.DecodeString(auth.HashHex)
	if err != nil || len(hash) != 32 {
		return nil, nil, nil, errors.New("override auth hash_hex decode failed")
	}
	return &auth, salt, hash, nil
}

// LoadOverrideAuthFingerprint loads and validates override_auth.json and returns its fingerprint.
func LoadOverrideAuthFingerprint(authPath string) (string, error) {
	var fp string
	err := withOverrideAuthReadLock(authPath, func() error {
		auth, _, _, lerr := loadAndValidateOverrideAuth(authPath)
		if lerr != nil {
			return lerr
		}
		fp = ComputeOverrideAuthFingerprint(auth)
		return nil
	})
	if err != nil {
		return "", err
	}
	return fp, nil
}

func verifyHumanOverridePassphraseLocked(authPath, passphrase string) (string, error) {
	auth, salt, wantHash, err := loadAndValidateOverrideAuth(authPath)
	if err != nil {
		return "", err
	}
	cand, err := pbkdf2.Key(sha256.New, passphrase, salt, auth.Iterations, 32)
	if err != nil {
		return "", fmt.Errorf("derive pbkdf2 key: %w", err)
	}
	if subtle.ConstantTimeCompare(cand, wantHash) != 1 {
		return "", errors.New("invalid human override passphrase")
	}
	return ComputeOverrideAuthFingerprint(auth), nil
}

// VerifyHumanOverridePassphrase verifies passphrase against override_auth.json in constant time.
func VerifyHumanOverridePassphrase(authPath, passphrase string) (string, error) {
	var fp string
	err := withOverrideAuthReadLock(authPath, func() error {
		var verr error
		fp, verr = verifyHumanOverridePassphraseLocked(authPath, passphrase)
		return verr
	})
	if err != nil {
		return "", err
	}
	return fp, nil
}

// RotateHumanOverrideAuth verifies oldPassphrase, derives a fresh salt/hash for newPassphrase,
// and atomically replaces override_auth.json under lock.
func RotateHumanOverrideAuth(authPath, oldPassphrase, newPassphrase string, now time.Time) error {
	return withOverrideAuthWriteLock(authPath, func() error {
		if fi, err := os.Lstat(authPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink at override auth path %s", authPath)
		}
		if _, err := verifyHumanOverridePassphraseLocked(authPath, oldPassphrase); err != nil {
			return err
		}
		data, err := buildOverrideAuthRecord(newPassphrase, now)
		if err != nil {
			return err
		}
		return writeAtomicFile(authPath, data)
	})
}

func (s *Store) overridesDir() string {
	return filepath.Join(s.dir, "overrides")
}

func (s *Store) overridePath(overrideID string) string {
	return filepath.Join(s.overridesDir(), overrideID+".json")
}

func (s *Store) overrideLockPath(overrideID string) string {
	return filepath.Join(s.overridesDir(), overrideID+".lock")
}

func overrideLockKey(overrideID string) string {
	return "override:" + overrideID
}

func (s *Store) withOverrideWriteLock(overrideID string, requireExisting bool, fn func() error) error {
	if s == nil || s.locks == nil {
		return errors.New("session store is not initialized")
	}
	if !validOverrideID.MatchString(overrideID) {
		return fmt.Errorf("invalid override_id %q", overrideID)
	}
	unlock := s.locks.Lock(overrideLockKey(overrideID))
	defer unlock()

	if requireExisting {
		fi, err := os.Lstat(s.overridePath(overrideID))
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink override file %s", s.overridePath(overrideID))
		}
	} else {
		if err := os.MkdirAll(s.overridesDir(), 0o700); err != nil {
			return fmt.Errorf("create overrides dir: %w", err)
		}
	}
	fl, err := acquireFileLock(s.overrideLockPath(overrideID))
	if err != nil {
		return err
	}
	defer func() {
		_ = fl.Unlock()
	}()
	return fn()
}

func (s *Store) withOverrideReadLock(overrideID string, fn func() error) error {
	if !validOverrideID.MatchString(overrideID) {
		return fmt.Errorf("invalid override_id %q", overrideID)
	}
	return s.withReadLock(overrideLockKey(overrideID), s.overridePath(overrideID), s.overrideLockPath(overrideID), "override", fn)
}

func validateOverrideActionAndSnapshot(rec *persistence.HumanOverride, schemaVersion int) error {
	if rec == nil {
		return errors.New("override record is nil")
	}
	switch rec.Action {
	case "commit":
		if rec.CommitBinding == nil {
			return errors.New("commit override requires non-nil CommitBinding")
		}
		if rec.CommitBinding.GitUnavailable {
			return errors.New("commit override cannot have GitUnavailable=true")
		}
		if !((rec.CommitBinding.FileHashesTracked && rec.CommitBinding.DeletedFilesTracked) || rec.CommitBinding.TreeSHA != "") {
			return errors.New("commit override requires a complete snapshot")
		}
		if len(rec.AuthorizedRefs) != 0 {
			return errors.New("commit override must not carry AuthorizedRefs")
		}
		if strings.TrimSpace(rec.TargetBranch) != "" {
			return errors.New("commit override must not carry TargetBranch")
		}
		return nil
	case "push":
		if rec.CommitBinding != nil {
			return errors.New("push override must not carry CommitBinding")
		}
		if strings.TrimSpace(rec.TargetBranch) != "" {
			return errors.New("push override must not carry TargetBranch")
		}
		if len(rec.AuthorizedRefs) == 0 {
			return errors.New("push override requires at least one AuthorizedRefs snapshot")
		}
		for _, snap := range rec.AuthorizedRefs {
			if snap.IsDelete {
				if schemaVersion < persistence.CurrentOverrideRecordSchemaVersion {
					return errors.New("legacy v1 push override cannot carry delete authorization")
				}
				if !IsValidCanonicalGitRef(snap.RemoteRef) {
					return fmt.Errorf("push delete override AuthorizedRefs remote_ref %q must be a canonical non-empty refs/* ref", snap.RemoteRef)
				}
				if !isValidNonZeroGitHexOID(snap.ExpectedRemoteOID) {
					return errors.New("push delete override AuthorizedRefs entry requires a valid non-zero expected_remote_oid")
				}
				if snap.CommitSHA != "" || snap.TreeSHA != "" {
					return errors.New("push delete override AuthorizedRefs entry must not carry commit_sha or tree_sha")
				}
				if snap.Ref != "" {
					return fmt.Errorf("push delete override AuthorizedRefs entry must not carry source ref %q", snap.Ref)
				}
				continue
			}
			if snap.ExpectedRemoteOID != "" {
				return errors.New("push update override AuthorizedRefs entry must not carry expected_remote_oid")
			}
			if !isValidGitHexOID(snap.CommitSHA) || !isValidGitHexOID(snap.TreeSHA) {
				return errors.New("push override AuthorizedRefs entry has invalid commit/tree SHA")
			}
			if schemaVersion >= persistence.CurrentOverrideRecordSchemaVersion {
				if !IsValidCanonicalGitRef(snap.Ref) {
					return fmt.Errorf("push override AuthorizedRefs ref %q must be a canonical non-empty refs/* ref", snap.Ref)
				}
				if !IsValidCanonicalGitRef(snap.RemoteRef) {
					return fmt.Errorf("push override AuthorizedRefs remote_ref %q must be a canonical non-empty refs/* ref", snap.RemoteRef)
				}
			} else {
				if snap.Ref != "" && !IsValidCanonicalGitRef(snap.Ref) {
					return fmt.Errorf("push override AuthorizedRefs ref %q must be empty or canonical refs/*", snap.Ref)
				}
				if snap.RemoteRef != "" && !IsValidCanonicalGitRef(snap.RemoteRef) {
					return fmt.Errorf("push override AuthorizedRefs remote_ref %q must be empty or canonical refs/*", snap.RemoteRef)
				}
			}
		}
		return nil
	case "merge":
		if rec.CommitBinding != nil {
			return errors.New("merge override must not carry CommitBinding")
		}
		if len(rec.AuthorizedRefs) == 0 {
			return errors.New("merge override requires at least one AuthorizedRefs snapshot")
		}
		if schemaVersion >= persistence.CurrentOverrideRecordSchemaVersion {
			if !strings.HasPrefix(rec.TargetBranch, "refs/heads/") || len(rec.TargetBranch) <= len("refs/heads/") || !IsValidCanonicalGitRef(rec.TargetBranch) {
				return fmt.Errorf("merge override target_branch %q must be a canonical local branch refs/heads/...", rec.TargetBranch)
			}
		}
		for _, snap := range rec.AuthorizedRefs {
			if snap.IsDelete || snap.ExpectedRemoteOID != "" {
				return errors.New("merge override AuthorizedRefs entry must not carry delete authorization or expected_remote_oid")
			}
			if !isValidGitHexOID(snap.CommitSHA) || !isValidGitHexOID(snap.TreeSHA) {
				return errors.New("merge override AuthorizedRefs entry has invalid commit/tree SHA")
			}
			if snap.Ref != "" && !IsValidCanonicalGitRef(snap.Ref) {
				return fmt.Errorf("merge override AuthorizedRefs ref %q must be empty or canonical refs/*", snap.Ref)
			}
			if snap.RemoteRef != "" {
				return fmt.Errorf("merge override AuthorizedRefs entry must not carry remote_ref %q", snap.RemoteRef)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported override action %q (allowed: commit, push, merge)", rec.Action)
	}
}

func validateOverrideMetadata(rec *persistence.HumanOverride, schemaVersion int) error {
	if rec == nil {
		return errors.New("override record is nil")
	}
	if !rec.CreatedByTTY {
		return errors.New("override must be created from an interactive TTY")
	}
	if !rec.HumanSecretVerified {
		return errors.New("override requires verified human passphrase")
	}
	if strings.TrimSpace(rec.Reason) == "" {
		return errors.New("override reason must be non-empty")
	}
	if !isValidHexLen(rec.AuthFingerprint, 64) {
		return errors.New("override auth_fingerprint must be 64 hex chars")
	}
	if strings.TrimSpace(rec.WorkspacePath) == "" {
		return errors.New("override workspace_path must be non-empty")
	}
	if strings.TrimSpace(rec.GitDir) == "" {
		return errors.New("override git_dir must be non-empty")
	}
	if rec.CreatedAt.IsZero() {
		return errors.New("override created_at must be set")
	}
	if !rec.ExpiresAt.After(rec.CreatedAt) {
		return errors.New("override expires_at must be after created_at")
	}
	if rec.ExpiresAt.Sub(rec.CreatedAt) > MaxOverrideTTL {
		return fmt.Errorf("override TTL exceeds maximum %s", MaxOverrideTTL)
	}
	return validateOverrideActionAndSnapshot(rec, schemaVersion)
}

// CreateHumanOverride validates and persists a human override record under lock, returning
// the one-time raw bearer token `<overrideID>.<secret>` while storing ONLY its SHA-256 digest.
func (s *Store) CreateHumanOverride(rec *persistence.HumanOverride) (string, error) {
	if rec == nil {
		return "", errors.New("override record is nil")
	}
	if rec.RevokedAt != nil {
		return "", errors.New("cannot create an already-revoked override")
	}
	if err := validateOverrideMetadata(rec, persistence.CurrentOverrideRecordSchemaVersion); err != nil {
		return "", err
	}
	idHex, err := cryptoRandHex(8)
	if err != nil {
		return "", fmt.Errorf("generate override id: %w", err)
	}
	secret, err := cryptoRandHex(32)
	if err != nil {
		return "", fmt.Errorf("generate override secret: %w", err)
	}
	overrideID := "ovr_" + idHex
	rawToken := overrideID + "." + secret
	sum := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(sum[:])

	cp := *rec
	cp.SchemaVersion = persistence.CurrentOverrideRecordSchemaVersion
	cp.OverrideID = overrideID
	cp.TokenSHA256 = tokenHash
	cp.AuthFingerprint = strings.ToLower(cp.AuthFingerprint)
	if rec.AuthorizedRefs != nil {
		cp.AuthorizedRefs = append([]persistence.AuthorizedRefSnapshot(nil), rec.AuthorizedRefs...)
	}

	err = s.withOverrideWriteLock(overrideID, false, func() error {
		data, err := json.MarshalIndent(cp, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal override: %w", err)
		}
		return writeAtomicFile(s.overridePath(overrideID), append(data, '\n'))
	})
	if err != nil {
		return "", err
	}

	rec.SchemaVersion = cp.SchemaVersion
	rec.OverrideID = cp.OverrideID
	rec.TokenSHA256 = cp.TokenSHA256
	return rawToken, nil
}

func (s *Store) loadHumanOverrideLocked(overrideID string) (*persistence.HumanOverride, error) {
	raw, err := os.ReadFile(s.overridePath(overrideID))
	if err != nil {
		return nil, err
	}
	var rec persistence.HumanOverride
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse override %s: %w", overrideID, err)
	}
	if rec.OverrideID != overrideID {
		return nil, fmt.Errorf("override_id mismatch in %s", overrideID)
	}
	return &rec, nil
}

// LoadHumanOverride loads an override record by ID under lock.
func (s *Store) LoadHumanOverride(overrideID string) (*persistence.HumanOverride, error) {
	if !validOverrideID.MatchString(overrideID) {
		return nil, fmt.Errorf("invalid override_id %q", overrideID)
	}
	var rec *persistence.HumanOverride
	err := s.withOverrideReadLock(overrideID, func() error {
		var lerr error
		rec, lerr = s.loadHumanOverrideLocked(overrideID)
		return lerr
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// RevokeHumanOverride marks an override record revoked atomically under lock.
func (s *Store) RevokeHumanOverride(overrideID string, now time.Time) error {
	if !validOverrideID.MatchString(overrideID) {
		return fmt.Errorf("invalid override_id %q", overrideID)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return s.withOverrideWriteLock(overrideID, true, func() error {
		rec, err := s.loadHumanOverrideLocked(overrideID)
		if err != nil {
			return err
		}
		if rec.RevokedAt == nil {
			t := now.UTC()
			rec.RevokedAt = &t
			data, err := json.MarshalIndent(rec, "", "  ")
			if err != nil {
				return fmt.Errorf("marshal override: %w", err)
			}
			return writeAtomicFile(s.overridePath(overrideID), append(data, '\n'))
		}
		return nil
	})
}

// VerifyHumanOverrideToken cryptographically verifies rawToken against stored digest,
// metadata invariants, revocation, expiry, and the live override_auth.json fingerprint.
func (s *Store) VerifyHumanOverrideToken(rawToken, authPath string, now time.Time) (*persistence.HumanOverride, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tok := strings.TrimSpace(rawToken)
	overrideID, secret, ok := strings.Cut(tok, ".")
	if !ok || !validOverrideID.MatchString(overrideID) || !isValidHexLen(secret, 64) {
		return nil, fmt.Errorf("%w: malformed override token", ErrOverrideInvalid)
	}
	rec, err := s.LoadHumanOverride(overrideID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOverrideInvalid, err)
	}
	sum := sha256.Sum256([]byte(tok))
	gotHash := hex.EncodeToString(sum[:])
	if !isValidHexLen(rec.TokenSHA256, 64) || subtle.ConstantTimeCompare([]byte(gotHash), []byte(strings.ToLower(rec.TokenSHA256))) != 1 {
		return nil, fmt.Errorf("%w: token digest mismatch", ErrOverrideInvalid)
	}
	if rec.SchemaVersion != persistence.CurrentOverrideSchemaVersion && rec.SchemaVersion != persistence.CurrentOverrideRecordSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported override schema version %d", ErrOverrideInvalid, rec.SchemaVersion)
	}
	if err := validateOverrideMetadata(rec, rec.SchemaVersion); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOverrideInvalid, err)
	}
	if rec.RevokedAt != nil {
		return nil, fmt.Errorf("%w: revoked at %s", ErrOverrideRevoked, rec.RevokedAt.UTC().Format(time.RFC3339))
	}
	if !now.Before(rec.ExpiresAt) {
		return nil, fmt.Errorf("%w: expired at %s", ErrOverrideExpired, rec.ExpiresAt.UTC().Format(time.RFC3339))
	}
	liveFP, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOverrideAuthMismatch, err)
	}
	if subtle.ConstantTimeCompare([]byte(liveFP), []byte(strings.ToLower(rec.AuthFingerprint))) != 1 {
		return nil, fmt.Errorf("%w: override_auth.json fingerprint mismatch (passphrase rotated or reinitialized)", ErrOverrideAuthMismatch)
	}
	return rec, nil
}

// ValidateHumanOverrideRecordForAction validates override record schema compatibility for
// the requested delivery action ("commit" | "push" | "merge") without leaking schema version
// branching into authorization callers:
//   - v1 commit: allowed
//   - v1 push: structurally allowed (target ref matching via MatchHumanOverridePushRef still requires non-empty Ref == RemoteRef)
//   - v1 merge: denied as ErrOverrideInvalid (lacks target_branch binding)
//   - v2 commit/push/merge: validated against full v2 invariants
func ValidateHumanOverrideRecordForAction(rec *persistence.HumanOverride, action string) error {
	if rec == nil {
		return fmt.Errorf("%w: override record is nil", ErrOverrideInvalid)
	}
	if rec.Action != action {
		return fmt.Errorf("%w: human override %s is scoped to action %q and cannot authorize %q",
			ErrOverrideActionMismatch, rec.OverrideID, rec.Action, action)
	}
	if rec.SchemaVersion != persistence.CurrentOverrideSchemaVersion && rec.SchemaVersion != persistence.CurrentOverrideRecordSchemaVersion {
		return fmt.Errorf("%w: unsupported override schema version %d", ErrOverrideInvalid, rec.SchemaVersion)
	}
	if err := validateOverrideActionAndSnapshot(rec, rec.SchemaVersion); err != nil {
		return fmt.Errorf("%w: %v", ErrOverrideInvalid, err)
	}
	if action == "merge" && rec.SchemaVersion < persistence.CurrentOverrideRecordSchemaVersion {
		return fmt.Errorf("%w: legacy v1 human override %s lacks target_branch binding; reissue a v2 merge override via `crossverify override --action merge`",
			ErrOverrideInvalid, rec.OverrideID)
	}
	return nil
}

// MatchHumanOverridePushRef evaluates whether rec authorizes pushing sourceRef -> remoteRef
// at (commitSHA, treeSHA) using v1 same-ref or v2 explicit remote_ref semantics.
// Returns refKnown=true when rec binds the target ref pair (distinguishing stale SHA from unknown ref).
func MatchHumanOverridePushRef(rec *persistence.HumanOverride, sourceRef, remoteRef, commitSHA, treeSHA string) (refKnown bool, matched bool) {
	if rec == nil || rec.Action != "push" {
		return false, false
	}
	if !IsValidCanonicalGitRef(sourceRef) || !IsValidCanonicalGitRef(remoteRef) {
		return false, false
	}
	if rec.SchemaVersion < persistence.CurrentOverrideRecordSchemaVersion {
		// Legacy v1 push override: allowed ONLY when provably same-ref (no empty-ref wildcard, no cross-ref).
		for _, authRef := range rec.AuthorizedRefs {
			if authRef.IsDelete {
				continue
			}
			if authRef.Ref != "" && sourceRef == authRef.Ref && remoteRef == authRef.Ref && (authRef.RemoteRef == "" || authRef.RemoteRef == remoteRef) {
				refKnown = true
				if strings.EqualFold(authRef.CommitSHA, commitSHA) && strings.EqualFold(authRef.TreeSHA, treeSHA) {
					return true, true
				}
			}
		}
		return refKnown, false
	}
	// v2 push override: requires canonical non-empty Ref, RemoteRef, CommitSHA, TreeSHA matching on all 4 fields.
	for _, authRef := range rec.AuthorizedRefs {
		if authRef.IsDelete {
			continue
		}
		if authRef.Ref != "" && authRef.RemoteRef != "" && sourceRef == authRef.Ref && remoteRef == authRef.RemoteRef {
			refKnown = true
			if strings.EqualFold(authRef.CommitSHA, commitSHA) && strings.EqualFold(authRef.TreeSHA, treeSHA) {
				return true, true
			}
		}
	}
	return refKnown, false
}
