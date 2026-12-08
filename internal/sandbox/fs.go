package sandbox

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"crossverify/internal/pathutil"
	"crossverify/internal/types"
)

const (
	MaxReadLines           = 250
	MaxOutputBytes         = 32 * 1024
	MaxReadFileBytes       = 10 * 1024 * 1024
	MaxLineBytes           = 4096
	paginationReserveBytes = 128
	maxGitIgnoreBytes      = 1024 * 1024
	defaultWalkMaxFiles    = 2000
	maxWalkMaxFiles        = 20000
)

var defaultDenyPatterns = []string{
	".env",
	".env.*",
	"*.pem",
	"*.key",
	"*secret*",
	"*credentials*",
	"id_rsa*",
	"id_ed25519*",
	"id_ecdsa*",
	"*.p12",
	"*.pfx",
	"*.jks",
	".npmrc",
	".pypirc",
	".netrc",
	"*kubeconfig*",
	"*.tfstate*",
	"override_auth.json",
}

var defaultSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"__pycache__":  true,
	".superpowers": true,
}

type GrepMatch struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// WorkspaceFileEntry describes a regular, non-denied workspace file returned by WalkWorkspaceFiles.
type WorkspaceFileEntry struct {
	RelPath         string `json:"rel_path"`
	Size            int64  `json:"size"`
	ModTimeUnixNano int64  `json:"mod_time_unix_nano"`
}

// WalkFilesStats records bounded, count-only exclusion and truncation statistics for a workspace walk.
// Zero denied paths are ever exposed.
type WalkFilesStats struct {
	ObservedDeniedCount int  // observed deny-excluded files/dirs (lower bound when DeniedSubtreePruned is true; zero path leakage)
	DeniedSubtreePruned bool // true when a denied directory subtree was pruned via filepath.SkipDir
	TruncatedByBudget   bool
}

type Sandbox struct {
	root                    string
	trustedCmds             map[string]types.VerifyCommand
	denyGlobs               []string
	gitIgnore               []string
	onBeforeIsolatedGitExec func()
}

func New(workspacePath string, trustedCmds map[string]types.VerifyCommand, extraDenyGlobs []string) (*Sandbox, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return nil, errors.New("workspace_path is required")
	}
	abs, err := filepath.Abs(filepath.FromSlash(workspacePath))
	if err != nil {
		return nil, fmt.Errorf("resolve workspace_path: %w", err)
	}
	eval, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("workspace_path does not exist or cannot be resolved: %w", err)
	}
	info, err := os.Stat(eval)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("workspace_path is not a directory: %s", eval)
	}

	deny := append([]string{}, defaultDenyPatterns...)
	for _, g := range extraDenyGlobs {
		if g = strings.TrimSpace(g); g != "" {
			deny = append(deny, g)
		}
	}

	cmds := map[string]types.VerifyCommand{}
	for k, v := range trustedCmds {
		cmds[k] = v
	}

	sb := &Sandbox{
		root:        filepath.Clean(eval),
		trustedCmds: cmds,
		denyGlobs:   deny,
		gitIgnore:   loadSimpleGitIgnore(eval),
	}
	return sb, nil
}

func (s *Sandbox) Root() string {
	return s.root
}

func (s *Sandbox) TrustedCommandIDs() []string {
	ids := make([]string, 0, len(s.trustedCmds))
	for k := range s.trustedCmds {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return ids
}

// EffectiveDenyGlobs returns a canonical, sorted, deduplicated slice of lowercased trimmed
// sensitive-file deny globs configured on this sandbox.
func (s *Sandbox) EffectiveDenyGlobs() []string {
	if s == nil || len(s.denyGlobs) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(s.denyGlobs))
	out := make([]string, 0, len(s.denyGlobs))
	for _, raw := range s.denyGlobs {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

const denyPolicyMatcherVersion = "v2"

// DenyPolicyDigest returns a deterministic SHA-256 hex digest over the matcher semantics version
// and the canonical JSON encoding of EffectiveDenyGlobs, invariant to input order, casing,
// whitespace, and duplicate patterns.
func (s *Sandbox) DenyPolicyDigest() string {
	globs := s.EffectiveDenyGlobs()
	payload := struct {
		MatcherVersion string   `json:"matcher_version"`
		Globs          []string `json:"globs"`
	}{
		MatcherVersion: denyPolicyMatcherVersion,
		Globs:          globs,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		var sb strings.Builder
		sb.WriteString("matcher_version:")
		sb.WriteString(denyPolicyMatcherVersion)
		sb.WriteByte('\n')
		for _, g := range globs {
			sb.WriteString(strconv.Itoa(len(g)))
			sb.WriteByte(':')
			sb.WriteString(g)
			sb.WriteByte('\n')
		}
		return types.SHA256Hex([]byte(sb.String()))
	}
	return types.SHA256Hex(b)
}

func loadSimpleGitIgnore(root string) []string {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	ignorePath := filepath.Join(root, ".gitignore")
	lstatInfo, err := os.Lstat(ignorePath)
	if err != nil {
		return nil
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || lstatInfo.IsDir() || !lstatInfo.Mode().IsRegular() {
		return nil
	}
	if lstatInfo.Size() > maxGitIgnoreBytes {
		return nil
	}
	f, err := os.Open(ignorePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	fdInfo, err := f.Stat()
	if err != nil {
		return nil
	}
	if fdInfo.IsDir() || !fdInfo.Mode().IsRegular() || fdInfo.Size() > maxGitIgnoreBytes {
		return nil
	}
	if !os.SameFile(lstatInfo, fdInfo) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGitIgnoreBytes+1))
	if err != nil || int64(len(data)) > maxGitIgnoreBytes {
		return nil
	}
	var pats []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 4096), maxGitIgnoreBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		pats = append(pats, strings.TrimRight(line, "/"))
	}
	return pats
}

func (s *Sandbox) resolveSafePath(relPath string) (string, string, error) {
	resolved, relSlash, missing, err := s.resolveSafePathAllowMissing(relPath)
	if err != nil {
		return "", "", err
	}
	if missing {
		return "", "", os.ErrNotExist
	}
	return resolved, relSlash, nil
}

// resolveSafePathAllowMissing delegates to the single shared pathutil.ResolveWorkspacePath
// containment and canonical identity implementation used by both sandbox and gate (F-009).
func (s *Sandbox) resolveSafePathAllowMissing(relPath string) (string, string, bool, error) {
	if relPath == "" || relPath == "." {
		return s.root, ".", false, nil
	}
	return pathutil.ResolveWorkspacePath(relPath, s.root, false)
}

func (s *Sandbox) assertWithinRoot(target string) error {
	if !pathutil.IsWithinCanonicalRoot(s.root, target) {
		return fmt.Errorf("path %q escapes workspace root", target)
	}
	return nil
}

// IsSensitivePath reports whether relPath matches the sandbox sensitive-file denylist.
func (s *Sandbox) IsSensitivePath(relPath string) bool {
	return s.isSensitive(relPath)
}

func (s *Sandbox) isSensitive(relPath string) bool {
	slashed := filepath.ToSlash(strings.TrimSpace(relPath))
	cleaned := path.Clean(strings.ReplaceAll(slashed, "\\", "/"))
	low := strings.ToLower(strings.TrimPrefix(cleaned, "./"))
	low = strings.TrimPrefix(low, "/")
	if low == "" || low == "." {
		return false
	}
	segments := strings.Split(low, "/")
	for _, pat := range s.denyGlobs {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if matchGlob(p, low) {
			return true
		}
		for _, seg := range segments {
			if ok, _ := path.Match(p, seg); ok {
				return true
			}
		}
	}
	return false
}

// ShouldSkipDir reports whether a directory should be excluded during workspace tree walks
// (default skip directories such as .git, vendor, node_modules, .venv, plus .gitignore patterns).
func (s *Sandbox) ShouldSkipDir(relSlash, name string) bool {
	return s.shouldSkipDir(relSlash, name)
}

func (s *Sandbox) shouldSkipDir(relSlash, name string) bool {
	if defaultSkipDirs[name] {
		return true
	}
	for _, pat := range s.gitIgnore {
		if pat == name || pat == relSlash {
			return true
		}
		if ok, _ := path.Match(pat, name); ok {
			return true
		}
	}
	return false
}

func (s *Sandbox) isSensitiveDirSubtree(relSlash, name string) bool {
	lowRel := strings.ToLower(strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(relSlash))), "./"))
	lowRel = strings.TrimPrefix(lowRel, "/")
	lowName := strings.ToLower(strings.TrimSpace(name))
	if lowRel == "" || lowRel == "." || lowName == "" {
		return false
	}
	for _, pat := range s.denyGlobs {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if ok, _ := path.Match(p, lowName); ok {
				return true
			}
			continue
		}
		if strings.HasSuffix(p, "/**") || strings.HasSuffix(p, "/**/") {
			if matchGlob(p, lowRel) {
				return true
			}
		}
	}
	return false
}

// verifyInputNoSymlinks checks the caller-supplied path before symlink dereferencing so that
// in-root file/directory symlinks and reparse points are rejected even when their target lies
// inside s.root.
func (s *Sandbox) verifyInputNoSymlinks(relPath string) error {
	if relPath == "" || relPath == "." {
		return nil
	}
	native := filepath.FromSlash(relPath)
	if !filepath.IsAbs(native) {
		rawCand := filepath.Clean(filepath.Join(s.root, native))
		if !pathutil.IsWithinCanonicalRoot(s.root, rawCand) {
			return fmt.Errorf("path %q escapes workspace root", relPath)
		}
		rawRel, err := filepath.Rel(s.root, rawCand)
		if err != nil || rawRel == ".." || strings.HasPrefix(rawRel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("path %q escapes workspace root", relPath)
		}
		rawRelSlash := filepath.ToSlash(rawRel)
		if s.isSensitive(rawRelSlash) {
			return fmt.Errorf("access denied: %q matches sensitive file denylist", rawRelSlash)
		}
		if rawRel == "." {
			return nil
		}
		segs := strings.Split(rawRel, string(os.PathSeparator))
		cur := s.root
		for i, seg := range segs {
			if seg == "" || seg == "." {
				continue
			}
			cur = filepath.Join(cur, seg)
			segInfo, lerr := os.Lstat(cur)
			if lerr != nil {
				return lerr
			}
			if segInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("access denied: %q is or traverses a symlink", rawRelSlash)
			}
			if i < len(segs)-1 && segInfo.Mode().Type() != fs.ModeDir {
				return fmt.Errorf("access denied: %q traverses a non-directory or reparse point", rawRelSlash)
			}
		}
		return nil
	}

	rawCand := filepath.Clean(native)
	rootInfo, err := os.Stat(s.root)
	if err != nil {
		return err
	}
	reachedRoot := false
	cur := rawCand
	for {
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if cur != rawCand {
				if st, serr := os.Stat(cur); serr == nil && os.SameFile(st, rootInfo) {
					reachedRoot = true
					break
				}
			}
			return fmt.Errorf("access denied: %q is or traverses a symlink", relPath)
		}
		if os.SameFile(fi, rootInfo) {
			reachedRoot = true
			break
		}
		if cur != rawCand && fi.Mode().Type() != fs.ModeDir {
			return fmt.Errorf("access denied: %q traverses a non-directory or reparse point", relPath)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if !reachedRoot {
		return fmt.Errorf("path %q escapes workspace root", relPath)
	}
	return nil
}

// verifyCanonicalSegmentsNoSymlink verifies every path segment from s.root down to resolved
// is symlink-free and that filepath.EvalSymlinks(resolved) still matches resolved within s.root.
func (s *Sandbox) verifyCanonicalSegmentsNoSymlink(resolved string) error {
	cleanResolved := filepath.Clean(resolved)
	if !pathutil.IsWithinCanonicalRoot(s.root, cleanResolved) {
		return fmt.Errorf("path %q escapes workspace root", resolved)
	}
	rel, err := filepath.Rel(s.root, cleanResolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("path %q escapes workspace root", resolved)
	}
	relSlash := filepath.ToSlash(rel)
	if rel != "." {
		segs := strings.Split(rel, string(os.PathSeparator))
		cur := s.root
		for i, seg := range segs {
			if seg == "" || seg == "." {
				continue
			}
			cur = filepath.Join(cur, seg)
			segInfo, lerr := os.Lstat(cur)
			if lerr != nil {
				return lerr
			}
			if segInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("access denied: %q is or traverses a symlink", relSlash)
			}
			if i < len(segs)-1 && segInfo.Mode().Type() != fs.ModeDir {
				return fmt.Errorf("access denied: %q traverses a non-directory or reparse point", relSlash)
			}
		}
	}
	evalResolved, err := filepath.EvalSymlinks(cleanResolved)
	if err != nil {
		return err
	}
	cleanEval := filepath.Clean(evalResolved)
	if cleanEval != cleanResolved || !pathutil.IsWithinCanonicalRoot(s.root, cleanEval) {
		return fmt.Errorf("access denied: %q symlink resolution mismatch", relSlash)
	}
	return nil
}

// openSafeRegularFileCore resolves relPath inside s.root, rejects sensitive paths, symlinks,
// directories, and non-regular files, opens the file once, and verifies descriptor identity
// (os.SameFile) and post-open symlink-free containment to prevent TOCTOU swaps.
func (s *Sandbox) openSafeRegularFileCore(relPath string) (f *os.File, relSlash string, info os.FileInfo, err error) {
	if s == nil {
		return nil, "", nil, errors.New("sandbox is nil")
	}
	resolved, relSlash, err := s.resolveSafePath(relPath)
	if err != nil {
		return nil, "", nil, err
	}
	if s.isSensitive(relSlash) {
		return nil, "", nil, fmt.Errorf("access denied: %q matches sensitive file denylist", relSlash)
	}
	if err := s.verifyInputNoSymlinks(relPath); err != nil {
		return nil, "", nil, err
	}
	lstatInfo, err := os.Lstat(resolved)
	if err != nil {
		return nil, "", nil, err
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 {
		return nil, "", nil, fmt.Errorf("access denied: %q is a symlink", relSlash)
	}
	if lstatInfo.IsDir() {
		return nil, "", nil, fmt.Errorf("%q is a directory", relSlash)
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, "", nil, fmt.Errorf("access denied: %q is not a regular file", relSlash)
	}
	if err := s.verifyCanonicalSegmentsNoSymlink(resolved); err != nil {
		return nil, "", nil, err
	}

	f, err = os.Open(resolved)
	if err != nil {
		return nil, "", nil, err
	}
	fdInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, "", nil, err
	}
	if fdInfo.IsDir() || !fdInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", nil, fmt.Errorf("access denied: %q is not a regular file", relSlash)
	}
	if !os.SameFile(lstatInfo, fdInfo) {
		_ = f.Close()
		return nil, "", nil, fmt.Errorf("access denied: %q changed concurrently during open", relSlash)
	}
	if err := s.verifyCanonicalSegmentsNoSymlink(resolved); err != nil {
		_ = f.Close()
		return nil, "", nil, err
	}
	postInfo, err := os.Lstat(resolved)
	if err != nil {
		_ = f.Close()
		return nil, "", nil, err
	}
	if postInfo.Mode()&os.ModeSymlink != 0 || !postInfo.Mode().IsRegular() || !os.SameFile(postInfo, fdInfo) {
		_ = f.Close()
		return nil, "", nil, fmt.Errorf("access denied: %q changed concurrently during open", relSlash)
	}
	return f, relSlash, fdInfo, nil
}

// openSafeRegularFile opens a verified non-sensitive regular file and enforces MaxReadFileBytes.
func (s *Sandbox) openSafeRegularFile(relPath string) (f *os.File, relSlash string, info os.FileInfo, err error) {
	f, relSlash, info, err = s.openSafeRegularFileCore(relPath)
	if err != nil {
		return nil, "", nil, err
	}
	if info.Size() > MaxReadFileBytes {
		_ = f.Close()
		return nil, "", nil, fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
	}
	return f, relSlash, info, nil
}

func (s *Sandbox) HashWorkspaceFile(relPath string) (string, error) {
	f, relSlash, _, err := s.openSafeRegularFile(relPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxReadFileBytes+1))
	if err != nil {
		return "", err
	}
	if n > MaxReadFileBytes {
		return "", fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReadWorkspaceBytes opens a verified non-sensitive regular workspace file once via
// openSafeRegularFile, reads up to MaxReadFileBytes from that handle, and returns the exact
// bytes, their SHA-256 hex digest, canonical workspace-relative slash path, and FileInfo.
func (s *Sandbox) ReadWorkspaceBytes(relPath string) (data []byte, sha256Hex string, relSlash string, info os.FileInfo, err error) {
	f, relSlash, info, err := s.openSafeRegularFile(relPath)
	if err != nil {
		return nil, "", "", nil, err
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, MaxReadFileBytes+1))
	if err != nil {
		return nil, "", "", nil, err
	}
	if int64(len(data)) > MaxReadFileBytes {
		return nil, "", "", nil, fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
	}
	return data, types.SHA256Hex(data), relSlash, info, nil
}

// ReadWorkspaceBytesLimited opens a verified non-sensitive regular workspace file once via
// openSafeRegularFileCore, checks info.Size() > maxBytes on the opened handle before reading,
// and bounds reads via io.LimitReader(f, limit+1) so concurrently growing files cannot exceed
// maxBytes (or MaxReadFileBytes) in memory. When the file exceeds maxBytes (<= MaxReadFileBytes),
// it returns tooLarge=true with err=nil.
func (s *Sandbox) ReadWorkspaceBytesLimited(relPath string, maxBytes int64) (data []byte, sha256Hex string, relSlash string, tooLarge bool, err error) {
	if maxBytes < 0 {
		return nil, "", "", false, fmt.Errorf("maxBytes (%d) must be non-negative", maxBytes)
	}
	f, relSlash, info, err := s.openSafeRegularFileCore(relPath)
	if err != nil {
		return nil, "", "", false, err
	}
	defer f.Close()

	if maxBytes > MaxReadFileBytes {
		if info.Size() > MaxReadFileBytes {
			return nil, "", "", false, fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
		}
		data, err = io.ReadAll(io.LimitReader(f, MaxReadFileBytes+1))
		if err != nil {
			return nil, "", "", false, err
		}
		if int64(len(data)) > MaxReadFileBytes {
			return nil, "", "", false, fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
		}
		return data, types.SHA256Hex(data), relSlash, false, nil
	}

	if info.Size() > maxBytes {
		return nil, "", relSlash, true, nil
	}
	data, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", "", false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, "", relSlash, true, nil
	}
	return data, types.SHA256Hex(data), relSlash, false, nil
}

var (
	walkDirFn   = filepath.WalkDir
	walkLstatFn = os.Lstat
)

// isCrossVerifyAtomicTempFile matches CrossVerify's own transient atomic-write staging files
// created by writeFileAtomic (".cv-atomic-<pid>-<16hex>.tmp"). Skipping them prevents
// concurrent task promotions from being indexed as workspace files or tripping Lstat ENOENT races.
func isCrossVerifyAtomicTempFile(name string) bool {
	if !strings.HasPrefix(name, ".cv-atomic-") || !strings.HasSuffix(name, ".tmp") {
		return false
	}
	body := strings.TrimSuffix(strings.TrimPrefix(name, ".cv-atomic-"), ".tmp")
	pidStr, randHex, ok := strings.Cut(body, "-")
	if !ok || pidStr == "" || pidStr[0] < '1' || pidStr[0] > '9' || len(randHex) != 16 {
		return false
	}
	for i := 0; i < len(pidStr); i++ {
		if pidStr[i] < '0' || pidStr[i] > '9' {
			return false
		}
	}
	for i := 0; i < len(randHex); i++ {
		c := randHex[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *Sandbox) shouldSkipWalkErrorEntry(relSlash, name string, d fs.DirEntry) bool {
	skip, _, _ := s.classifyWalkErrorSkip(relSlash, name, d)
	return skip
}

func (s *Sandbox) classifyWalkErrorSkip(relSlash, name string, d fs.DirEntry) (skip bool, denied bool, deniedDir bool) {
	if relSlash == "" || relSlash == "." {
		return false, false, false
	}
	if isCrossVerifyAtomicTempFile(name) {
		return true, false, false
	}
	segs := strings.Split(relSlash, "/")
	for i := 0; i < len(segs)-1; i++ {
		ancRel := strings.Join(segs[:i+1], "/")
		if s.shouldSkipDir(ancRel, segs[i]) {
			return true, false, false
		}
		if s.isSensitiveDirSubtree(ancRel, segs[i]) {
			return true, true, true
		}
	}
	if d != nil {
		if d.Type()&os.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return true, false, false
		}
		if d.IsDir() {
			if s.shouldSkipDir(relSlash, name) {
				return true, false, false
			}
			if s.isSensitiveDirSubtree(relSlash, name) {
				return true, true, true
			}
			return false, false, false
		}
		if !d.Type().IsRegular() {
			return true, false, false
		}
		if s.isSensitive(relSlash) {
			return true, true, false
		}
		return false, false, false
	}
	if s.shouldSkipDir(relSlash, name) {
		return true, false, false
	}
	if s.isSensitiveDirSubtree(relSlash, name) {
		return true, true, true
	}
	if s.isSensitive(relSlash) {
		return true, true, false
	}
	return false, false, false
}

// WalkWorkspaceFiles performs a bounded, deny-filtered walk of regular files under s.root.
// It skips noise/ignored directories, symlinks, reparse points, non-regular files, and sensitive
// paths, stopping cleanly with truncated=true when regular non-denied files would exceed maxFiles.
// Unexpected filesystem enumeration or stat errors on non-skipped paths (including os.ErrNotExist
// for an observed entry) are returned rather than silently producing a partial inventory.
// Returned entries are sorted lexicographically by RelPath.
func (s *Sandbox) WalkWorkspaceFiles(maxFiles int) (entries []WorkspaceFileEntry, truncated bool, err error) {
	entries, stats, err := s.WalkWorkspaceFilesWithStats(maxFiles)
	return entries, stats.TruncatedByBudget, err
}

// WalkWorkspaceFilesWithStats performs the same bounded, deny-filtered walk as WalkWorkspaceFiles
// while also returning count-only exclusion and truncation statistics (never leaking denied paths).
func (s *Sandbox) WalkWorkspaceFilesWithStats(maxFiles int) (entries []WorkspaceFileEntry, stats WalkFilesStats, err error) {
	if s == nil {
		return nil, WalkFilesStats{}, errors.New("sandbox is nil")
	}
	if maxFiles <= 0 {
		maxFiles = defaultWalkMaxFiles
	}
	if maxFiles > maxWalkMaxFiles {
		maxFiles = maxWalkMaxFiles
	}

	entries = make([]WorkspaceFileEntry, 0)
	walkErr := walkDirFn(s.root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if p == s.root {
				return fmt.Errorf("walk workspace root: %w", werr)
			}
			if pathutil.IsWithinCanonicalRoot(s.root, p) {
				if rel, rerr := filepath.Rel(s.root, p); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
					relSlash := filepath.ToSlash(rel)
					name := filepath.Base(p)
					if d != nil && d.Name() != "" {
						name = d.Name()
					}
					if skip, denied, deniedDir := s.classifyWalkErrorSkip(relSlash, name, d); skip {
						if denied {
							stats.ObservedDeniedCount++
							if deniedDir {
								stats.DeniedSubtreePruned = true
							}
						}
						if d != nil && d.IsDir() {
							return filepath.SkipDir
						}
						return nil
					}
					return fmt.Errorf("walk workspace %q: %w", relSlash, werr)
				}
			}
			return fmt.Errorf("walk workspace %q: %w", p, werr)
		}
		if p == s.root {
			return nil
		}
		if !pathutil.IsWithinCanonicalRoot(s.root, p) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(s.root, p)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.Type()&os.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			if s.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			if s.isSensitiveDirSubtree(relSlash, d.Name()) {
				stats.ObservedDeniedCount++
				stats.DeniedSubtreePruned = true
				return filepath.SkipDir
			}
			dirInfo, lerr := walkLstatFn(p)
			if lerr != nil {
				return fmt.Errorf("walk workspace lstat dir %q: %w", relSlash, lerr)
			}
			if dirInfo.Mode().Type() != fs.ModeDir {
				return filepath.SkipDir
			}
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}
		if isCrossVerifyAtomicTempFile(d.Name()) {
			return nil
		}
		if s.isSensitive(relSlash) {
			stats.ObservedDeniedCount++
			return nil
		}

		linfo, lerr := walkLstatFn(p)
		if lerr != nil {
			return fmt.Errorf("walk workspace lstat file %q: %w", relSlash, lerr)
		}
		if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
			return nil
		}

		if len(entries) >= maxFiles {
			stats.TruncatedByBudget = true
			return fs.SkipAll
		}

		entries = append(entries, WorkspaceFileEntry{
			RelPath:         relSlash,
			Size:            linfo.Size(),
			ModTimeUnixNano: linfo.ModTime().UnixNano(),
		})
		return nil
	})
	if errors.Is(walkErr, fs.SkipAll) {
		walkErr = nil
	}
	if walkErr != nil {
		return nil, WalkFilesStats{}, walkErr
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].RelPath < entries[j].RelPath
	})
	return entries, stats, nil
}

// HashWorkspaceTree computes a bounded deterministic SHA-256 digest of non-ignored files
// inside s.root (used for non-Git code_delivery revision invalidation). Fails closed with
// an error if the workspace exceeds file/byte bounds or any entry cannot be read.
func (s *Sandbox) HashWorkspaceTree() (string, error) {
	const (
		maxTreeFiles = 2000
		maxTreeBytes = 50 * 1024 * 1024
	)
	type entry struct {
		rel   string
		full  string
		isSym bool
		mode  fs.FileMode
	}
	var entries []entry
	err := filepath.WalkDir(s.root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if p != s.root && isCrossVerifyAtomicTempFile(filepath.Base(p)) {
				return nil
			}
			return walkErr
		}
		if p == s.root {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if s.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if isCrossVerifyAtomicTempFile(d.Name()) {
			return nil
		}
		if len(entries) >= maxTreeFiles {
			return fmt.Errorf("workspace tree exceeds %d files for non-git revision hashing", maxTreeFiles)
		}
		info, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		entries = append(entries, entry{
			rel:   relSlash,
			full:  p,
			isSym: info.Mode()&os.ModeSymlink != 0,
			mode:  info.Mode(),
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })

	h := sha256.New()
	var totalBytes int64
	for _, e := range entries {
		h.Write([]byte("F:"))
		h.Write([]byte(e.rel))
		h.Write([]byte("|m:"))
		h.Write([]byte(strconv.FormatUint(uint64(e.mode.Perm()), 8)))
		if e.isSym {
			target, rerr := os.Readlink(e.full)
			if rerr != nil {
				return "", rerr
			}
			h.Write([]byte("|sym:"))
			h.Write([]byte(target))
			h.Write([]byte("\n"))
			continue
		}
		if !e.mode.IsRegular() {
			return "", fmt.Errorf("non-regular file %q cannot be hashed", e.rel)
		}
		f, oerr := os.Open(e.full)
		if oerr != nil {
			return "", oerr
		}
		fh := sha256.New()
		n, cerr := io.Copy(fh, io.LimitReader(f, maxTreeBytes-totalBytes+1))
		_ = f.Close()
		if cerr != nil {
			return "", cerr
		}
		totalBytes += n
		if totalBytes > maxTreeBytes {
			return "", fmt.Errorf("workspace tree exceeds %d bytes for non-git revision hashing", maxTreeBytes)
		}
		h.Write([]byte("|sha:"))
		h.Write([]byte(hex.EncodeToString(fh.Sum(nil))))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// lfNormHashWriter hashes bytes with CRLF (\r\n) normalized to LF (\n) for Windows autocrlf comparison.
type lfNormHashWriter struct {
	h          io.Writer
	pendingCR  bool
}

func (w *lfNormHashWriter) Write(p []byte) (int, error) {
	n := len(p)
	for _, b := range p {
		if w.pendingCR {
			if b == '\n' {
				_, _ = w.h.Write([]byte{'\n'})
				w.pendingCR = false
				continue
			}
			_, _ = w.h.Write([]byte{'\r'})
			w.pendingCR = false
		}
		if b == '\r' {
			w.pendingCR = true
			continue
		}
		_, _ = w.h.Write([]byte{b})
	}
	return n, nil
}

func (w *lfNormHashWriter) Flush() {
	if w.pendingCR {
		_, _ = w.h.Write([]byte{'\r'})
		w.pendingCR = false
	}
}

// hashFileVerifyingDiffLines opens relPath ONCE, verifies every delivered diff hunk line matches
// the exact corresponding line in that open file handle, and returns (rawSHA256, lfSHA256, true)
// ONLY when all expected lines match (preventing F-005 post-diff mutation TOCTOU fingerprinting).
func (s *Sandbox) hashFileVerifyingDiffLines(relPath string, expectedLines map[int]string) (rawSHA, lfSHA string, ok bool) {
	resolved, relSlash, err := s.resolveSafePath(relPath)
	if err != nil || s.isSensitive(relSlash) {
		return "", "", false
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxReadFileBytes {
		return "", "", false
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", "", false
	}
	defer f.Close()

	rawHasher := sha256.New()
	lfHasher := sha256.New()
	lfW := &lfNormHashWriter{h: lfHasher}
	br := bufio.NewReaderSize(io.TeeReader(io.LimitReader(f, MaxReadFileBytes+1), io.MultiWriter(rawHasher, lfW)), 8192)

	var totalBytes int64
	matched := 0
	lineNo := 0
	for {
		var lineBuf []byte
		sawEOF := false
		for {
			chunk, rerr := br.ReadSlice('\n')
			if len(chunk) > 0 {
				totalBytes += int64(len(chunk))
				if totalBytes > MaxReadFileBytes {
					return "", "", false
				}
				lineBuf = append(lineBuf, chunk...)
			}
			if rerr == nil {
				break
			}
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				sawEOF = true
				break
			}
			return "", "", false
		}
		if len(lineBuf) == 0 && sawEOF {
			break
		}
		lineNo++
		if exp, want := expectedLines[lineNo]; want {
			got := string(lineBuf)
			got = strings.TrimSuffix(got, "\n")
			got = strings.TrimSuffix(got, "\r")
			if got != exp {
				return "", "", false
			}
			matched++
		}
		if sawEOF {
			break
		}
	}
	if matched != len(expectedLines) {
		return "", "", false
	}
	lfW.Flush()
	return hex.EncodeToString(rawHasher.Sum(nil)), hex.EncodeToString(lfHasher.Sum(nil)), true
}

// hashEmptyFileVerified confirms relPath is a regular non-sensitive 0-byte file on disk and
// returns its exact SHA-256 digests so +0,0 pure-deletion diffs retain fingerprint credit (F-006).
func (s *Sandbox) hashEmptyFileVerified(relPath string) (string, string, bool) {
	resolved, relSlash, err := s.resolveSafePath(relPath)
	if err != nil || s.isSensitive(relSlash) {
		return "", "", false
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() || info.Size() != 0 {
		return "", "", false
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	var probe [1]byte
	n, rerr := f.Read(probe[:])
	if n != 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
		return "", "", false
	}
	emptySum := sha256.Sum256(nil)
	emptyHex := hex.EncodeToString(emptySum[:])
	return emptyHex, emptyHex, true
}

// hashFileVerifyingMinLines confirms relPath is a regular non-sensitive file with at least
// minLines lines and returns its exact raw & LF-normalized SHA-256 digests (F-006).
func (s *Sandbox) hashFileVerifyingMinLines(relPath string, minLines int) (string, string, bool) {
	resolved, relSlash, err := s.resolveSafePath(relPath)
	if err != nil || s.isSensitive(relSlash) {
		return "", "", false
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() || info.Size() > MaxReadFileBytes {
		return "", "", false
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", "", false
	}
	defer f.Close()

	rawHasher := sha256.New()
	lfHasher := sha256.New()
	lfW := &lfNormHashWriter{h: lfHasher}
	br := bufio.NewReaderSize(io.TeeReader(io.LimitReader(f, MaxReadFileBytes+1), io.MultiWriter(rawHasher, lfW)), 8192)

	var totalBytes int64
	lineNo := 0
	for {
		sawEOF := false
		lineBytes := 0
		for {
			chunk, rerr := br.ReadSlice('\n')
			if len(chunk) > 0 {
				totalBytes += int64(len(chunk))
				if totalBytes > MaxReadFileBytes {
					return "", "", false
				}
				lineBytes += len(chunk)
			}
			if rerr == nil {
				break
			}
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				sawEOF = true
				break
			}
			return "", "", false
		}
		if lineBytes == 0 && sawEOF {
			break
		}
		lineNo++
		if sawEOF {
			break
		}
	}
	if lineNo < minLines {
		return "", "", false
	}
	lfW.Flush()
	return hex.EncodeToString(rawHasher.Sum(nil)), hex.EncodeToString(lfHasher.Sum(nil)), true
}

func (s *Sandbox) ReadFile(relPath string, startLine, endLine int) (string, bool, error) {
	content, truncated, _, _, _, _, _, _, _, _, err := s.readFileWithMeta(relPath, startLine, endLine)
	return content, truncated, err
}

// ReadFileSpanDetailed reads a bounded span (or full file when startLine==0) and reports
// whether line-count/byte-budget truncation occurred, whether any delivered line exceeded
// MaxLineBytes, and the actual total line count of the file (F-004).
func (s *Sandbox) ReadFileSpanDetailed(relPath string, startLine, endLine int) (content string, ev *types.FileEvidence, truncated bool, anyLineTruncated bool, totalLines int, err error) {
	content, truncated, anyLineTruncated, firstLine, lastLine, totalLines, canonicalRel, contentSHA, contentLFSHA, visibleRanges, redactedRanges, err := s.readFileWithMetaDetailed(relPath, startLine, endLine)
	if err != nil {
		return "", nil, false, false, 0, err
	}
	if firstLine > 0 && lastLine >= firstLine && canonicalRel != "" {
		ev = &types.FileEvidence{
			Path:                canonicalRel,
			StartLine:           firstLine,
			EndLine:             lastLine,
			Source:              "read_file",
			ContentSHA256:       contentSHA,
			ContentLFSHA256:     contentLFSHA,
			SourceContentSHA256: contentSHA,
			SourceLFSHA256:      contentLFSHA,
			VisibleLineRanges:   visibleRanges,
			RedactedLineRanges:  redactedRanges,
		}
	}
	return content, ev, truncated, anyLineTruncated, totalLines, nil
}

func clipLineRanges(ranges []types.LineRange, minLine, maxLine int) []types.LineRange {
	if len(ranges) == 0 || minLine <= 0 || maxLine < minLine {
		return nil
	}
	var out []types.LineRange
	for _, r := range ranges {
		if r.EndLine < minLine || r.StartLine > maxLine {
			continue
		}
		lo := r.StartLine
		if lo < minLine {
			lo = minLine
		}
		hi := r.EndLine
		if hi > maxLine {
			hi = maxLine
		}
		out = append(out, types.LineRange{StartLine: lo, EndLine: hi})
	}
	return out
}

func (s *Sandbox) readFileWithMeta(relPath string, startLine, endLine int) (content string, truncated bool, firstLine int, lastLine int, totalLines int, canonicalRel string, contentSHA string, contentLFSHA string, visibleRanges []types.LineRange, redactedRanges []types.LineRange, err error) {
	content, truncated, _, firstLine, lastLine, totalLines, canonicalRel, contentSHA, contentLFSHA, visibleRanges, redactedRanges, err = s.readFileWithMetaDetailed(relPath, startLine, endLine)
	return
}

func (s *Sandbox) readFileWithMetaDetailed(relPath string, startLine, endLine int) (content string, truncated bool, anyLineTruncated bool, firstLine int, lastLine int, totalLines int, canonicalRel string, contentSHA string, contentLFSHA string, visibleRanges []types.LineRange, redactedRanges []types.LineRange, err error) {
	resolved, relSlash, err := s.resolveSafePath(relPath)
	if err != nil {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, err
	}
	if s.isSensitive(relSlash) {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, fmt.Errorf("access denied: %q matches sensitive file denylist", relSlash)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, err
	}
	if info.IsDir() {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, fmt.Errorf("%q is a directory, use list_dir", relSlash)
	}
	if !info.Mode().IsRegular() {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, fmt.Errorf("access denied: %q is not a regular file", relSlash)
	}
	if info.Size() > MaxReadFileBytes {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
	}

	f, err := os.Open(resolved)
	if err != nil {
		return "", false, false, 0, 0, 0, "", "", "", nil, nil, err
	}
	defer f.Close()

	if startLine <= 0 {
		startLine = 1
	}
	reqEnd := endLine
	if reqEnd > 0 && reqEnd < startLine {
		reqEnd = startLine
	}
	maxEnd := startLine + MaxReadLines - 1
	if reqEnd > 0 && reqEnd < maxEnd {
		maxEnd = reqEnd
	}

	fileHasher := sha256.New()
	lfHasher := sha256.New()
	lfW := &lfNormHashWriter{h: lfHasher}
	limited := io.TeeReader(io.LimitReader(f, MaxReadFileBytes+1), io.MultiWriter(fileHasher, lfW))
	br := bufio.NewReaderSize(limited, 8192)

	var totalBytes int64
	var binaryProbe []byte
	var captured []struct {
		no            int
		text          string
		lineTruncated bool
	}
	inPEMBeforeStart := false

	lineNo := 0
	for {
		var lineBuf []byte
		totalLineBytes := 0
		sawEOF := false
		for {
			chunk, rerr := br.ReadSlice('\n')
			if len(chunk) > 0 {
				totalBytes += int64(len(chunk))
				if totalBytes > MaxReadFileBytes {
					return "", false, false, 0, 0, 0, "", "", "", nil, nil, fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, MaxReadFileBytes)
				}
				if len(binaryProbe) < 512 {
					need := 512 - len(binaryProbe)
					if len(chunk) < need {
						need = len(chunk)
					}
					binaryProbe = append(binaryProbe, chunk[:need]...)
					for _, b := range chunk[:need] {
						if b == 0 {
							return "", false, false, 0, 0, 0, "", "", "", nil, nil, fmt.Errorf("file %q appears to be binary", relSlash)
						}
					}
				}
				totalLineBytes += len(chunk)
				if len(lineBuf) < MaxLineBytes+2 {
					rem := (MaxLineBytes + 2) - len(lineBuf)
					if len(chunk) < rem {
						lineBuf = append(lineBuf, chunk...)
					} else {
						lineBuf = append(lineBuf, chunk[:rem]...)
					}
				}
			}
			if rerr == nil {
				break
			}
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				sawEOF = true
				break
			}
			return "", false, false, 0, 0, 0, "", "", "", nil, nil, rerr
		}

		if totalLineBytes == 0 && sawEOF {
			break
		}
		lineNo++
		// Trim trailing \r\n or \n from captured line prefix when line wasn't truncated past newline.
		lineTruncated := totalLineBytes > MaxLineBytes+2
		trimmed := lineBuf
		if !lineTruncated {
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
				trimmed = trimmed[:len(trimmed)-1]
				totalLineBytes--
			}
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
				totalLineBytes--
			}
		} else {
			// Best-effort subtract trailing newline from totalLineBytes if EOF didn't cut before newline.
			if !sawEOF && totalLineBytes > 0 {
				totalLineBytes--
			}
		}
		if len(trimmed) > MaxLineBytes {
			lineTruncated = true
		}

		if lineNo < startLine {
			inPEMBeforeStart = advancePEMState(string(trimmed), inPEMBeforeStart)
		} else if lineNo >= startLine && lineNo <= maxEnd {
			var lineStr string
			if lineTruncated {
				prefix := trimHeadUTF8(string(trimmed), MaxLineBytes)
				lineStr = fmt.Sprintf("%s... [line %d truncated: %d bytes total]", prefix, lineNo, totalLineBytes)
			} else {
				lineStr = string(trimmed)
			}
			captured = append(captured, struct {
				no            int
				text          string
				lineTruncated bool
			}{no: lineNo, text: lineStr, lineTruncated: lineTruncated})
		}

		if sawEOF {
			break
		}
	}

	lfW.Flush()
	contentSHA = hex.EncodeToString(fileHasher.Sum(nil))
	contentLFSHA = hex.EncodeToString(lfHasher.Sum(nil))
	total := lineNo
	if total == 0 {
		// Genuinely empty 0-byte file inspected from line 1.
		if startLine <= 1 {
			return "", false, false, 1, 1, 0, relSlash, contentSHA, contentLFSHA, nil, nil, nil
		}
		return fmt.Sprintf("[file %s has 0 lines; start_line=%d is past EOF]", relSlash, startLine), false, false, 0, 0, 0, relSlash, contentSHA, contentLFSHA, nil, nil, nil
	}
	if startLine > total {
		return fmt.Sprintf("[file %s has %d lines; start_line=%d is past EOF]", relSlash, total, startLine), false, false, 0, 0, total, relSlash, contentSHA, contentLFSHA, nil, nil, nil
	}

	effEnd := reqEnd
	if effEnd <= 0 || effEnd > total {
		effEnd = total
	}
	if effEnd > startLine+MaxReadLines-1 {
		effEnd = startLine + MaxReadLines - 1
		truncated = true
	}

	// Plane 2 egress redaction: run RedactLinesWithRanges over the captured slice before
	// byte-budget formatting so raw secrets never leak even on truncated lines, while Plane 1
	// contentSHA/contentLFSHA remain exact raw disk digests.
	var sliceBuf strings.Builder
	sliceCount := 0
	for _, item := range captured {
		if item.no > effEnd {
			break
		}
		sliceBuf.WriteString(item.text)
		sliceBuf.WriteByte('\n')
		sliceCount++
	}
	var redactedSliceLines []string
	var rawVisible, rawRedacted []types.LineRange
	if sliceCount > 0 {
		var redText string
		redText, rawVisible, rawRedacted, _ = redactLinesWithRangesState(sliceBuf.String(), startLine, inPEMBeforeStart)
		redactedSliceLines = strings.Split(strings.TrimSuffix(redText, "\n"), "\n")
	}

	budget := MaxOutputBytes - paginationReserveBytes
	if budget < 256 {
		budget = MaxOutputBytes
	}

	var out strings.Builder
	firstWritten := 0
	lastWritten := startLine - 1
	for i := 0; i < sliceCount; i++ {
		item := captured[i]
		lineText := item.text
		if i < len(redactedSliceLines) {
			lineText = redactedSliceLines[i]
		}
		entry := fmt.Sprintf("%d: %s\n", item.no, lineText)
		if out.Len()+len(entry) > budget {
			if firstWritten == 0 {
				// Always emit at least startLine so pagination strictly advances.
				prefix := fmt.Sprintf("%d: ", item.no)
				suffix := "... [truncated]\n"
				avail := budget - len(prefix) - len(suffix)
				if avail < 0 {
					avail = 0
				}
				out.WriteString(prefix)
				out.WriteString(trimHeadUTF8(lineText, avail))
				out.WriteString(suffix)
				firstWritten = item.no
				lastWritten = item.no
				anyLineTruncated = true
			}
			truncated = true
			break
		}
		out.WriteString(entry)
		if item.lineTruncated {
			anyLineTruncated = true
		}
		if firstWritten == 0 {
			firstWritten = item.no
		}
		lastWritten = item.no
	}
	if truncated && lastWritten < total {
		out.WriteString(fmt.Sprintf("[truncated at line %d of %d; call read_file with start_line=%d end_line=%d]\n",
			lastWritten, total, lastWritten+1, min(total, lastWritten+MaxReadLines)))
	}
	if firstWritten > 0 && lastWritten >= firstWritten {
		visibleRanges = clipLineRanges(rawVisible, firstWritten, lastWritten)
		redactedRanges = clipLineRanges(rawRedacted, firstWritten, lastWritten)
	}
	return out.String(), truncated, anyLineTruncated, firstWritten, lastWritten, total, relSlash, contentSHA, contentLFSHA, visibleRanges, redactedRanges, nil
}

// ExtractReadFileEvidence recomputes exact line evidence from delivered read_file text
// (e.g. after a grace-turn cap trims tool output).
func ExtractReadFileEvidence(delivered, canonicalRel string) []types.FileEvidence {
	if strings.TrimSpace(canonicalRel) == "" {
		return nil
	}
	firstLine, lastLine := 0, 0
	redactedLines := map[int]bool{}
	sc := bufio.NewScanner(strings.NewReader(delivered))
	sc.Buffer(make([]byte, 16*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		colon := strings.Index(line, ": ")
		if colon <= 0 {
			continue
		}
		n, err := strconv.Atoi(line[:colon])
		if err != nil || n <= 0 {
			continue
		}
		body := strings.TrimSpace(line[colon+2:])
		// Require actual surviving non-marker content on the line (prevent crediting a line cut right after its label).
		if body == "" || body == "... [truncated]" || strings.HasPrefix(body, "[grace-turn output cap reached") {
			continue
		}
		if containsRedactionMarker(body) {
			redactedLines[n] = true
		}
		if firstLine == 0 || n < firstLine {
			firstLine = n
		}
		if n > lastLine {
			lastLine = n
		}
	}
	if firstLine == 0 {
		return nil
	}
	var visRanges, redRanges []types.LineRange
	if len(redactedLines) > 0 {
		for n := firstLine; n <= lastLine; n++ {
			if redactedLines[n] {
				redRanges = appendMergedLineRange(redRanges, n)
			} else {
				visRanges = appendMergedLineRange(visRanges, n)
			}
		}
	}
	return []types.FileEvidence{{
		Path:               filepath.ToSlash(canonicalRel),
		StartLine:          firstLine,
		EndLine:            lastLine,
		Source:             "read_file",
		VisibleLineRanges:  visRanges,
		RedactedLineRanges: redRanges,
	}}
}

func (s *Sandbox) ListDir(relPath string, maxDepth int) ([]string, error) {
	if maxDepth <= 0 {
		maxDepth = 3
	}
	resolved, baseRel, err := s.resolveSafePath(relPath)
	if err != nil {
		return nil, err
	}
	var entries []string
	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == resolved {
			return nil
		}
		relFromStart, err := filepath.Rel(resolved, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(relFromStart)
		depth := strings.Count(relSlash, "/") + 1
		fullRel := relSlash
		if baseRel != "." && baseRel != "" {
			fullRel = baseRel + "/" + relSlash
		}
		if d.IsDir() {
			if s.shouldSkipDir(fullRel, d.Name()) {
				return filepath.SkipDir
			}
			entries = append(entries, fullRel+"/")
			if depth >= maxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if s.isSensitive(fullRel) {
			return nil
		}
		entries = append(entries, fullRel)
		if len(entries) >= 500 {
			return fs.SkipAll
		}
		return nil
	})
	sort.Strings(entries)
	return entries, err
}

// ValidateDenyGlob validates pattern against the exact glob grammar supported by matchGlob.
// Deny globs use POSIX '/' path separators so validation is identical across Windows and Unix
// (trailing or prefix backslashes are never silently rewritten to '/').
func ValidateDenyGlob(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return errors.New("deny glob pattern must not be empty")
	}
	if strings.Contains(p, "**") {
		if strings.Count(p, "**") > 1 {
			return fmt.Errorf("invalid deny glob %q: multiple '**' wildcards are not supported", pattern)
		}
		parts := strings.Split(p, "**")
		prefix, suffix := parts[0], parts[1]
		if prefix != "" {
			if !strings.HasSuffix(prefix, "/") {
				return fmt.Errorf("invalid deny glob %q: prefix before '**' must end with '/'", pattern)
			}
			if strings.ContainsAny(prefix, "*?[]\\") {
				return fmt.Errorf("invalid deny glob %q: prefix before '**' must not contain glob metacharacters", pattern)
			}
		}
		if suffix != "" {
			if !strings.HasPrefix(suffix, "/") {
				return fmt.Errorf("invalid deny glob %q: suffix after '**' must start with '/'", pattern)
			}
			trimmedSuffix := strings.TrimPrefix(suffix, "/")
			if err := validateGlobSyntax(trimmedSuffix); err != nil {
				return fmt.Errorf("invalid deny glob %q: %w", pattern, err)
			}
		}
		return nil
	}
	if err := validateGlobSyntax(p); err != nil {
		return fmt.Errorf("invalid deny glob %q: %w", pattern, err)
	}
	return nil
}

func validateGlobSyntax(p string) error {
	if _, err := path.Match(p, "probe"); err != nil {
		return err
	}
	// Go's path.Match accepts inverted character ranges like [z-a] (which never match);
	// reject them so deny globs cannot silently fail to protect files.
	for i := 0; i < len(p); {
		switch p[i] {
		case '\\':
			i++
			if i >= len(p) {
				return path.ErrBadPattern
			}
			_, n := utf8.DecodeRuneInString(p[i:])
			i += n
		case '[':
			i++
			if i < len(p) && p[i] == '^' {
				i++
			}
			nrange := 0
			for {
				if i < len(p) && p[i] == ']' && nrange > 0 {
					i++
					break
				}
				lo, next, err := scanGlobClassRune(p, i)
				if err != nil {
					return err
				}
				i = next
				if i < len(p) && p[i] == '-' {
					hi, nextHi, err := scanGlobClassRune(p, i+1)
					if err != nil {
						return err
					}
					if lo > hi {
						return fmt.Errorf("%w: inverted character range %q-%q", path.ErrBadPattern, lo, hi)
					}
					i = nextHi
				}
				nrange++
			}
		default:
			_, n := utf8.DecodeRuneInString(p[i:])
			i += n
		}
	}
	return nil
}

func scanGlobClassRune(p string, i int) (rune, int, error) {
	if i >= len(p) || p[i] == '-' || p[i] == ']' {
		return 0, i, path.ErrBadPattern
	}
	if p[i] == '\\' {
		i++
		if i >= len(p) {
			return 0, i, path.ErrBadPattern
		}
	}
	r, n := utf8.DecodeRuneInString(p[i:])
	if r == utf8.RuneError && n == 1 {
		return 0, i, path.ErrBadPattern
	}
	i += n
	if i >= len(p) {
		return 0, i, path.ErrBadPattern
	}
	return r, i, nil
}

func matchGlob(pattern, relSlash string) bool {
	// Keep POSIX backslash escapes in pattern intact across platforms (never call
	// filepath.ToSlash on pattern); normalize only the filesystem path relSlash.
	pattern = strings.TrimSpace(pattern)
	relSlash = filepath.ToSlash(relSlash)
	if pattern == "" || pattern == "*" || pattern == "**/*" {
		return true
	}
	if strings.Contains(pattern, "**") {
		// Support recursive patterns such as "**/*.ext", "**/a/b.yaml", "dir/**/sub/*.ext",
		// "dir/**", and multi-"**" patterns like "**/secrets/**".
		parts := strings.Split(pattern, "**")
		prefix := strings.TrimSuffix(parts[0], "/")
		remaining := relSlash
		if prefix != "" {
			if relSlash == prefix {
				remaining = ""
			} else if strings.HasPrefix(relSlash, prefix+"/") {
				remaining = strings.TrimPrefix(relSlash, prefix+"/")
			} else {
				return false
			}
		}
		restParts := parts[1:]
		if len(restParts) == 1 {
			suffix := strings.TrimPrefix(restParts[0], "/")
			if suffix == "" {
				return true
			}
			if remaining == "" {
				return false
			}
			for cur := remaining; ; {
				if ok, _ := path.Match(suffix, cur); ok {
					return true
				}
				idx := strings.IndexByte(cur, '/')
				if idx < 0 {
					break
				}
				cur = cur[idx+1:]
			}
			return false
		}
		return matchDoubleStarRest(restParts, remaining)
	}
	if ok, _ := path.Match(pattern, relSlash); ok {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(relSlash)); ok {
			return true
		}
	}
	return false
}

// matchDoubleStarRest matches the remaining parts after the first "**" when a pattern
// contains multiple "**" wildcards (e.g. "**/secrets/**" or "a/**/b/**/*.yaml").
// Each middle part is bounded on both sides by "**", so earliest component-boundary
// matching is exact and linear in len(restParts)*len(segs).
func matchDoubleStarRest(restParts []string, remaining string) bool {
	var segs []string
	if remaining != "" {
		segs = strings.Split(remaining, "/")
	}
	pos := 0
	for _, rawMid := range restParts[:len(restParts)-1] {
		mid := strings.Trim(rawMid, "/")
		if mid == "" {
			continue
		}
		segCount := strings.Count(mid, "/") + 1
		matched := false
		for i := pos; i+segCount <= len(segs); i++ {
			cand := strings.Join(segs[i:i+segCount], "/")
			if ok, _ := path.Match(mid, cand); ok {
				pos = i + segCount
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	suffix := strings.TrimPrefix(restParts[len(restParts)-1], "/")
	if suffix == "" {
		return true
	}
	for i := pos; i < len(segs); i++ {
		cand := strings.Join(segs[i:], "/")
		if ok, _ := path.Match(suffix, cand); ok {
			return true
		}
	}
	return false
}

func (s *Sandbox) GlobFiles(pattern string) ([]string, error) {
	var matches []string
	err := filepath.WalkDir(s.root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || p == s.root {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if s.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if s.isSensitive(relSlash) {
			return nil
		}
		if matchGlob(pattern, relSlash) {
			matches = append(matches, relSlash)
			if len(matches) >= 500 {
				return fs.SkipAll
			}
		}
		return nil
	})
	sort.Strings(matches)
	return matches, err
}

func (s *Sandbox) GrepSearch(pattern, relPath, fileGlob string, maxMatches int) ([]GrepMatch, bool, error) {
	if strings.TrimSpace(pattern) == "" {
		return nil, false, errors.New("grep pattern is required")
	}
	if maxMatches <= 0 {
		maxMatches = 100
	}
	if maxMatches > 300 {
		maxMatches = 300
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(pattern))
	}

	resolved, _, err := s.resolveSafePath(relPath)
	if err != nil {
		return nil, false, err
	}

	var matches []GrepMatch
	truncated := false

	scanFile := func(fullPath, relSlash string) error {
		if s.isSensitive(relSlash) {
			return nil
		}
		// Resolve symlinks per file so symlinks pointing outside workspace or to sensitive files cannot bypass jail.
		safeFull, safeRel, err := s.resolveSafePath(relSlash)
		if err != nil || s.isSensitive(safeRel) {
			return nil
		}
		if fileGlob != "" && !matchGlob(fileGlob, relSlash) {
			return nil
		}
		info, err := os.Stat(safeFull)
		if err != nil || info.IsDir() || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
			return nil
		}
		f, err := os.Open(safeFull)
		if err != nil {
			return nil
		}
		defer f.Close()

		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		inPEM := false
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if strings.IndexByte(line, 0) >= 0 {
				return nil // skip binary file
			}
			redactedLine, nextPEM, _, _ := redactSingleLine(line, inPEM, false)
			inPEM = nextPEM
			if re.MatchString(line) {
				txt := strings.TrimSpace(redactedLine)
				if len(txt) > 300 {
					txt = trimHeadUTF8(txt, 300) + "..."
				}
				matches = append(matches, GrepMatch{Path: relSlash, Line: lineNo, Text: txt})
				if len(matches) >= maxMatches {
					truncated = true
					return fs.SkipAll
				}
			}
		}
		return nil
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		rel, _ := filepath.Rel(s.root, resolved)
		_ = scanFile(resolved, filepath.ToSlash(rel))
		return matches, truncated, nil
	}

	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || p == resolved {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if s.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		return scanFile(p, relSlash)
	})
	if errors.Is(err, fs.SkipAll) {
		err = nil
	}
	return matches, truncated, err
}

// ExecuteTool dispatches reviewer tool calls by name and returns (outputText, inspectedPaths, error).
func (s *Sandbox) ExecuteTool(ctx context.Context, name string, argsJSON string) (string, []string, error) {
	out, evs, err := s.ExecuteToolWithEvidence(ctx, name, argsJSON)
	if err != nil {
		return "", nil, err
	}
	seen := map[string]bool{}
	var paths []string
	for _, ev := range evs {
		if ev.Path != "" && !seen[ev.Path] {
			seen[ev.Path] = true
			paths = append(paths, ev.Path)
		}
	}
	return out, paths, nil
}

// ExecuteToolWithEvidence dispatches reviewer tool calls and returns exact range-aware
// current working-tree evidence derived strictly from delivered content.
func (s *Sandbox) ExecuteToolWithEvidence(ctx context.Context, name string, argsJSON string) (string, []types.FileEvidence, error) {
	if strings.TrimSpace(argsJSON) == "" {
		argsJSON = "{}"
	}
	var rawArgs map[string]any
	if err := json.Unmarshal([]byte(argsJSON), &rawArgs); err != nil {
		return "", nil, fmt.Errorf("invalid JSON arguments for tool %s: %w", name, err)
	}

	strArg := func(key string) string {
		if v, ok := rawArgs[key]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
		return ""
	}
	intArg := func(key string) int {
		if v, ok := rawArgs[key]; ok {
			if f, ok := v.(float64); ok {
				return int(f)
			}
		}
		return 0
	}
	strSliceArg := func(key string) []string {
		v, ok := rawArgs[key]
		if !ok || v == nil {
			return nil
		}
		arr, ok := v.([]any)
		if !ok {
			return nil
		}
		var out []string
		for _, item := range arr {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	switch name {
	case "read_file":
		p := strArg("path")
		content, _, firstLine, lastLine, _, canonicalRel, contentSHA, contentLFSHA, visibleRanges, redactedRanges, err := s.readFileWithMeta(p, intArg("start_line"), intArg("end_line"))
		if err != nil {
			return "", nil, err
		}
		var evs []types.FileEvidence
		if firstLine > 0 && lastLine >= firstLine && canonicalRel != "" {
			evs = []types.FileEvidence{{
				Path:                canonicalRel,
				StartLine:           firstLine,
				EndLine:             lastLine,
				Source:              "read_file",
				ContentSHA256:       contentSHA,
				ContentLFSHA256:     contentLFSHA,
				SourceContentSHA256: contentSHA,
				SourceLFSHA256:      contentLFSHA,
				VisibleLineRanges:   visibleRanges,
				RedactedLineRanges:  redactedRanges,
			}}
		}
		return content, evs, nil

	case "list_dir":
		entries, err := s.ListDir(strArg("path"), intArg("max_depth"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(entries)
		return string(b), nil, nil

	case "glob_files":
		matches, err := s.GlobFiles(strArg("pattern"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(matches)
		return string(b), nil, nil

	case "grep_search":
		matches, truncated, err := s.GrepSearch(strArg("pattern"), strArg("path"), strArg("glob"), intArg("max_matches"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(map[string]any{"matches": matches, "truncated": truncated})
		return string(b), nil, nil

	case "git_status":
		res, err := s.GitStatus(ctx)
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	case "git_diff":
		base := strArg("base")
		res, err := s.GitDiff(ctx, base, strSliceArg("paths"))
		if err != nil {
			return "", nil, err
		}
		var evs []types.FileEvidence
		if res.Available && s.isEligibleWorkingTreeDiffBase(ctx, base) {
			var linesByFile map[string]map[int]string
			var pureEmptyFiles map[string]bool
			var pureDelAnchors map[string]int
			evs, linesByFile, pureEmptyFiles, pureDelAnchors = ExtractDiffEvidenceWithMeta(res.Output, s.root)
			type shaPair struct {
				raw string
				lf  string
				ok  bool
			}
			shaCache := map[string]shaPair{}
			for i := range evs {
				if evs[i].IsDeletion || evs[i].Path == "" {
					continue
				}
				sp, cached := shaCache[evs[i].Path]
				if !cached {
					// F-005 & F-006: Fingerprint git_diff evidence when open file verifies EVERY delivered
					// hunk line matches, OR for genuine pure-deletion hunks (+0,0 empty file or verified anchor).
					if expLines := linesByFile[evs[i].Path]; len(expLines) > 0 {
						rawH, lfH, matched := s.hashFileVerifyingDiffLines(evs[i].Path, expLines)
						sp = shaPair{raw: rawH, lf: lfH, ok: matched}
					} else if pureEmptyFiles[evs[i].Path] {
						rawH, lfH, matched := s.hashEmptyFileVerified(evs[i].Path)
						sp = shaPair{raw: rawH, lf: lfH, ok: matched}
					} else if minLines := pureDelAnchors[evs[i].Path]; minLines > 0 {
						rawH, lfH, matched := s.hashFileVerifyingMinLines(evs[i].Path, minLines)
						sp = shaPair{raw: rawH, lf: lfH, ok: matched}
					}
					shaCache[evs[i].Path] = sp
				}
				if sp.ok {
					evs[i].ContentSHA256 = sp.raw
					evs[i].ContentLFSHA256 = sp.lf
					evs[i].SourceContentSHA256 = sp.raw
					evs[i].SourceLFSHA256 = sp.lf
				}
			}
		}
		b, _ := json.Marshal(res)
		return string(b), evs, nil

	case "git_log":
		res, err := s.GitLog(ctx, intArg("limit"), strArg("path"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	case "git_show":
		p := strArg("path")
		res, err := s.GitShow(ctx, strArg("rev"), p)
		if err != nil {
			return "", nil, err
		}
		// Historical git revision output never establishes live working-tree freshness.
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	case "run_verify_command":
		res, err := s.RunVerifyCommand(ctx, strArg("command_id"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	default:
		return "", nil, fmt.Errorf("unknown tool %q", name)
	}
}

// ExtractDiffStagedDigests computes per-path SHA-256 digests for each complete,
// untruncated, unredacted staged diff section delivered in git_diff(base="staged") output.
func ExtractDiffStagedDigests(deliveredDiff, workspaceRoot string) []types.StagedEvidenceDigest {
	if strings.TrimSpace(deliveredDiff) == "" {
		return nil
	}
	var out []types.StagedEvidenceDigest
	seen := map[string]bool{}
	addDigest := func(raw, diffSHA string) {
		if raw == "" || raw == "/dev/null" {
			return
		}
		if workspaceRoot != "" {
			if _, rel, _, err := pathutil.ResolveWorkspacePath(raw, workspaceRoot, false); err == nil && rel != "" {
				raw = rel
			}
		}
		raw = filepath.ToSlash(raw)
		if raw == "" {
			return
		}
		key := raw + "\x00" + diffSHA
		if !seen[key] {
			seen[key] = true
			out = append(out, types.StagedEvidenceDigest{
				Path:       raw,
				DiffSHA256: diffSHA,
			})
		}
	}

	for _, sec := range parseDeliveredStagedDiffSections(deliveredDiff) {
		if !sec.eligibleForCredit() {
			continue
		}
		sum := sha256.Sum256([]byte(sec.rawSection))
		diffSHA := hex.EncodeToString(sum[:])
		addDigest(sec.pathB, diffSHA)
		if sec.pathA != "" && sec.pathA != sec.pathB {
			addDigest(sec.pathA, diffSHA)
		}
	}
	return out
}

// End of Sandbox tool dispatchers.
