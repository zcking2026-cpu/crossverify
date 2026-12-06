package sandbox

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"crossverify/internal/pathutil"
	"crossverify/internal/types"
)

const (
	// AbsentFileHashMarker represents a non-existent file in pre-write manifests and recovery entries.
	AbsentFileHashMarker = "<absent>"

	// DeletedFileHashMarker represents a deleted target file in expected post-write hashes.
	DeletedFileHashMarker = "<deleted>"

	// DirectoryFileHashMarker represents a live target path replaced by a directory on disk.
	DirectoryFileHashMarker = "<directory>"

	maxStageWorkspaceFiles = 10000
	backupBundleVersion    = 1
)

type backupBundleEntry struct {
	Path          string `json:"path"`
	Existed       bool   `json:"existed"`
	SHA256        string `json:"sha256"`
	Perm          uint32 `json:"perm,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
}

type verifiedBackupBundle struct {
	Version int                 `json:"version"`
	Entries []backupBundleEntry `json:"entries"`
}

func hasGitSegment(relSlash string) bool {
	for _, seg := range strings.Split(relSlash, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func isSensitivePathOrAncestor(sb *Sandbox, relSlash string) bool {
	if sb.IsSensitivePath(relSlash) {
		return true
	}
	cur := ""
	for _, seg := range strings.Split(relSlash, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if sb.IsSensitivePath(cur) {
			return true
		}
	}
	return false
}

// verifyPathNoSymlinksAllowMissing verifies rawPath has no symlinks or non-directory/reparse-point
// segments along existing components inside sb.Root(), while permitting missing target/parent segments
// for create operations.
func verifyPathNoSymlinksAllowMissing(sb *Sandbox, rawPath string) error {
	err := sb.verifyInputNoSymlinks(rawPath)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	native := filepath.FromSlash(rawPath)
	if !filepath.IsAbs(native) {
		return nil
	}

	cur := filepath.Clean(native)
	walkedUp := false
	for {
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("access denied: %q is or traverses a symlink", rawPath)
			}
			if walkedUp && info.Mode().Type() != fs.ModeDir {
				return fmt.Errorf("access denied: %q traverses a non-directory or reparse point", rawPath)
			}
			return sb.verifyInputNoSymlinks(cur)
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}
		walkedUp = true
		parent := filepath.Dir(cur)
		if parent == cur {
			return fmt.Errorf("path %q escapes workspace root", rawPath)
		}
		cur = parent
	}
}

func validateWorkspaceTargetPath(sb *Sandbox, rawPath string) (absPath, relSlash string, err error) {
	if sb == nil {
		return "", "", errors.New("sandbox is nil")
	}
	if strings.TrimSpace(rawPath) == "" || rawPath == "." {
		return "", "", errors.New("target path must not be empty or workspace root '.'")
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", "", fmt.Errorf("target path %q contains invalid NUL byte", rawPath)
	}
	absPath, relSlash, _, err = sb.resolveSafePathAllowMissing(rawPath)
	if err != nil {
		return "", "", err
	}
	if relSlash == "" || relSlash == "." || relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return "", "", fmt.Errorf("invalid target path %q", rawPath)
	}
	if hasGitSegment(relSlash) {
		return "", "", fmt.Errorf("access denied: %q targets protected .git metadata", relSlash)
	}
	if isSensitivePathOrAncestor(sb, relSlash) {
		return "", "", fmt.Errorf("access denied: %q matches sensitive file denylist", relSlash)
	}
	if err := verifyPathNoSymlinksAllowMissing(sb, rawPath); err != nil {
		return "", "", err
	}
	if err := verifyPathNoSymlinksAllowMissing(sb, relSlash); err != nil {
		return "", "", err
	}
	return absPath, relSlash, nil
}

// ValidateAndNormalizeFileEdits validates, normalizes, deduplicates, and sorts a batch of
// workspace-relative file edits, failing closed on escapes, symlinks, .git paths, sensitive globs,
// duplicate paths, invalid actions, oversized payloads, or non-empty delete content.
func ValidateAndNormalizeFileEdits(sb *Sandbox, edits []types.FileEditOp) ([]types.FileEditOp, []string, error) {
	if sb == nil {
		return nil, nil, errors.New("sandbox is nil")
	}
	if len(edits) == 0 {
		return nil, nil, errors.New("edits must not be empty")
	}

	norm := make([]types.FileEditOp, 0, len(edits))
	seen := make(map[string]struct{}, len(edits))
	var seenFold map[string]struct{}
	if runtime.GOOS == "windows" {
		seenFold = make(map[string]struct{}, len(edits))
	}

	for i, edit := range edits {
		_, relSlash, err := validateWorkspaceTargetPath(sb, edit.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("edit[%d] (%q): %w", i, edit.Path, err)
		}
		if _, dup := seen[relSlash]; dup {
			return nil, nil, fmt.Errorf("duplicate edit path %q", relSlash)
		}
		seen[relSlash] = struct{}{}
		if seenFold != nil {
			low := strings.ToLower(relSlash)
			if _, dup := seenFold[low]; dup {
				return nil, nil, fmt.Errorf("duplicate case-folded edit path %q", relSlash)
			}
			seenFold[low] = struct{}{}
		}

		switch edit.Action {
		case "create", "modify":
			if len(edit.Content) > MaxReadFileBytes {
				return nil, nil, fmt.Errorf("edit %q content exceeds maximum size (%d bytes)", relSlash, MaxReadFileBytes)
			}
		case "delete":
			if edit.Content != "" {
				return nil, nil, fmt.Errorf("delete edit %q must not carry non-empty content", relSlash)
			}
		default:
			return nil, nil, fmt.Errorf("edit %q has invalid action %q (expected create|modify|delete)", relSlash, edit.Action)
		}

		norm = append(norm, types.FileEditOp{
			Path:               relSlash,
			Action:             edit.Action,
			Content:            edit.Content,
			ExpectedBaseSHA256: edit.ExpectedBaseSHA256,
		})
	}

	sort.Slice(norm, func(i, j int) bool {
		return norm[i].Path < norm[j].Path
	})
	targetPaths := make([]string, len(norm))
	for i, e := range norm {
		targetPaths[i] = e.Path
	}
	return norm, targetPaths, nil
}

// ComputeBaseManifestAndStagedPatchSHA inspects live target states in sb, validates action and
// expected base hashes, and computes deterministic base-manifest and staged-patch SHA-256 digests.
func ComputeBaseManifestAndStagedPatchSHA(sb *Sandbox, normEdits []types.FileEditOp) (baseManifestSHA, stagedPatchSHA string, preWriteHashes, expectedPostHashes map[string]string, err error) {
	validated, _, err := ValidateAndNormalizeFileEdits(sb, normEdits)
	if err != nil {
		return "", "", nil, nil, err
	}

	preWriteHashes = make(map[string]string, len(validated))
	expectedPostHashes = make(map[string]string, len(validated))

	var baseBuf bytes.Buffer
	var patchBuf bytes.Buffer

	for _, edit := range validated {
		absPath, relSlash, _, err := sb.resolveSafePathAllowMissing(edit.Path)
		if err != nil {
			return "", "", nil, nil, err
		}

		linfo, lerr := os.Lstat(absPath)
		var preSHA string
		switch {
		case lerr == nil:
			if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
				return "", "", nil, nil, fmt.Errorf("access denied: target %q is a symlink, directory, or non-regular file", relSlash)
			}
			if edit.Action == "create" {
				return "", "", nil, nil, fmt.Errorf("create target %q already exists", relSlash)
			}
			_, liveSHA, _, _, rerr := sb.ReadWorkspaceBytes(relSlash)
			if rerr != nil {
				return "", "", nil, nil, fmt.Errorf("read live target %q: %w", relSlash, rerr)
			}
			if edit.ExpectedBaseSHA256 != "" && edit.ExpectedBaseSHA256 != liveSHA {
				return "", "", nil, nil, fmt.Errorf("base hash mismatch for %q: expected %s, got %s", relSlash, edit.ExpectedBaseSHA256, liveSHA)
			}
			preSHA = liveSHA

		case errors.Is(lerr, os.ErrNotExist):
			if edit.Action == "modify" || edit.Action == "delete" {
				return "", "", nil, nil, fmt.Errorf("%s target %q does not exist", edit.Action, relSlash)
			}
			if edit.ExpectedBaseSHA256 != "" && edit.ExpectedBaseSHA256 != AbsentFileHashMarker {
				return "", "", nil, nil, fmt.Errorf("base hash mismatch for absent target %q: expected %s", relSlash, edit.ExpectedBaseSHA256)
			}
			preSHA = AbsentFileHashMarker

		default:
			return "", "", nil, nil, lerr
		}

		var postSHA string
		if edit.Action == "delete" {
			postSHA = DeletedFileHashMarker
		} else {
			postSHA = types.SHA256Hex([]byte(edit.Content))
		}

		preWriteHashes[relSlash] = preSHA
		expectedPostHashes[relSlash] = postSHA

		baseBuf.WriteString(relSlash)
		baseBuf.WriteByte(':')
		baseBuf.WriteString(preSHA)
		baseBuf.WriteByte('\n')

		patchBuf.WriteString(relSlash)
		patchBuf.WriteByte('|')
		patchBuf.WriteString(edit.Action)
		patchBuf.WriteByte('|')
		patchBuf.WriteString(preSHA)
		patchBuf.WriteByte('|')
		patchBuf.WriteString(postSHA)
		patchBuf.WriteByte('\n')
	}

	return types.SHA256Hex(baseBuf.Bytes()), types.SHA256Hex(patchBuf.Bytes()), preWriteHashes, expectedPostHashes, nil
}

func resolvePathAllowMissingNoSymlinks(rawPath, label string) (absClean, canonPath string, err error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", "", fmt.Errorf("%s is required", label)
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", "", fmt.Errorf("%s contains invalid NUL byte", label)
	}
	abs, err := filepath.Abs(filepath.FromSlash(rawPath))
	if err != nil {
		return "", "", fmt.Errorf("resolve %s %q: %w", label, rawPath, err)
	}
	abs = filepath.Clean(abs)

	var tail []string
	cur := abs
	walkedUp := false
	for {
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if !isDarwinSystemRootSymlink(cur) {
					return "", "", fmt.Errorf("access denied: %s %q is or traverses a symlink", label, rawPath)
				}
				targetInfo, serr := os.Stat(cur)
				if serr != nil || targetInfo.Mode().Type() != fs.ModeDir {
					return "", "", fmt.Errorf("access denied: %s %q traverses a non-directory or broken symlink", label, rawPath)
				}
			} else {
				if walkedUp && info.Mode().Type() != fs.ModeDir {
					return "", "", fmt.Errorf("access denied: %s %q traverses a non-directory or reparse point", label, rawPath)
				}
				if !walkedUp && info.Mode().Type() != fs.ModeDir {
					return "", "", fmt.Errorf("%s %q exists and is not a directory", label, rawPath)
				}
			}
			if err := verifyAbsoluteDirSegmentsNoSymlink(cur, label, rawPath); err != nil {
				return "", "", err
			}
			evalAnc, eerr := filepath.EvalSymlinks(cur)
			if eerr != nil {
				return "", "", fmt.Errorf("resolve %s %q: %w", label, rawPath, eerr)
			}
			canon := filepath.Clean(evalAnc)
			for i := len(tail) - 1; i >= 0; i-- {
				canon = filepath.Join(canon, tail[i])
			}
			return abs, filepath.Clean(canon), nil
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", "", lerr
		}
		walkedUp = true
		tail = append(tail, filepath.Base(cur))
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", "", fmt.Errorf("cannot resolve ancestor for %s %q", label, rawPath)
		}
		cur = parent
	}
}

func ensureFreshStagingSubdir(dir string) (string, error) {
	if linfo, lerr := os.Lstat(dir); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || linfo.Mode().Type() != fs.ModeDir {
			return "", fmt.Errorf("access denied: staging subdir %q is not a real directory", dir)
		}
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			return "", rerr
		}
		if len(entries) > 0 {
			return "", fmt.Errorf("staging subdir %q already exists and is non-empty", dir)
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		if merr := os.Mkdir(dir, 0o700); merr != nil {
			return "", merr
		}
	} else {
		return "", lerr
	}

	eval, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	return filepath.Clean(eval), nil
}

// StageWorkspaceForExecution copies non-denied regular workspace files into <stagingRoot>/work,
// creates <stagingRoot>/tmp, and applies normEdits exclusively inside the staged work directory
// without modifying sb.Root().
func StageWorkspaceForExecution(sb *Sandbox, stagingRoot string, normEdits []types.FileEditOp) (stagingDir, stagingTmpDir string, err error) {
	if sb == nil {
		return "", "", errors.New("sandbox is nil")
	}
	var validated []types.FileEditOp
	if len(normEdits) > 0 {
		validated, _, err = ValidateAndNormalizeFileEdits(sb, normEdits)
		if err != nil {
			return "", "", err
		}
	}

	absStaging, canonStaging, err := resolvePathAllowMissingNoSymlinks(stagingRoot, "staging_root")
	if err != nil {
		return "", "", err
	}
	if pathutil.IsWithinCanonicalRoot(sb.Root(), canonStaging) ||
		pathutil.IsWithinCanonicalRoot(canonStaging, sb.Root()) ||
		pathutil.IsWithinCanonicalRoot(sb.Root(), absStaging) ||
		pathutil.IsWithinCanonicalRoot(absStaging, sb.Root()) {
		return "", "", fmt.Errorf("staging_root %q overlaps workspace root %q", stagingRoot, sb.Root())
	}

	if err := os.MkdirAll(absStaging, 0o700); err != nil {
		return "", "", fmt.Errorf("create staging_root %q: %w", stagingRoot, err)
	}
	evalRoot, err := filepath.EvalSymlinks(absStaging)
	if err != nil {
		return "", "", fmt.Errorf("resolve staging_root %q: %w", stagingRoot, err)
	}
	evalRoot = filepath.Clean(evalRoot)
	if _, err := validateRealDirectory(evalRoot, "staging_root"); err != nil {
		return "", "", err
	}

	workDir := filepath.Join(evalRoot, "work")
	tmpDir := filepath.Join(evalRoot, "tmp")

	stagingDir, err = ensureFreshStagingSubdir(workDir)
	if err != nil {
		return "", "", err
	}
	stagingTmpDir, err = ensureFreshStagingSubdir(tmpDir)
	if err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", "", err
	}

	cleanupOnErr := func(cause error) (string, string, error) {
		_ = os.RemoveAll(stagingDir)
		_ = os.RemoveAll(stagingTmpDir)
		return "", "", cause
	}

	entries, truncated, err := sb.WalkWorkspaceFiles(maxStageWorkspaceFiles)
	if err != nil {
		return cleanupOnErr(fmt.Errorf("walk workspace files for staging: %w", err))
	}
	if truncated {
		return cleanupOnErr(fmt.Errorf("workspace exceeds maximum staging file limit (%d)", maxStageWorkspaceFiles))
	}

	for _, entry := range entries {
		data, _, relSlash, info, rerr := sb.ReadWorkspaceBytes(entry.RelPath)
		if rerr != nil {
			return cleanupOnErr(fmt.Errorf("read workspace file %q for staging: %w", entry.RelPath, rerr))
		}
		dst := filepath.Join(stagingDir, filepath.FromSlash(relSlash))
		if !pathutil.IsWithinCanonicalRoot(stagingDir, dst) {
			return cleanupOnErr(fmt.Errorf("staged path %q escapes staging dir", relSlash))
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return cleanupOnErr(fmt.Errorf("create staging dir for %q: %w", relSlash, err))
		}
		perm := fs.FileMode(0o600)
		if info.Mode()&0o111 != 0 {
			perm = 0o700
		}
		if err := writeNewFileExclusive(dst, data, perm); err != nil {
			return cleanupOnErr(fmt.Errorf("stage workspace file %q: %w", relSlash, err))
		}
	}

	for _, edit := range validated {
		dst := filepath.Join(stagingDir, filepath.FromSlash(edit.Path))
		if !pathutil.IsWithinCanonicalRoot(stagingDir, dst) {
			return cleanupOnErr(fmt.Errorf("staged edit path %q escapes staging dir", edit.Path))
		}
		switch edit.Action {
		case "create":
			if _, serr := os.Lstat(dst); serr == nil {
				return cleanupOnErr(fmt.Errorf("staged create target %q already exists", edit.Path))
			} else if !errors.Is(serr, os.ErrNotExist) {
				return cleanupOnErr(serr)
			}
			// Guard against targets skipped by WalkWorkspaceFiles (e.g. .gitignore or vendor) that already exist live.
			if liveAbs, _, _, rerr := sb.resolveSafePathAllowMissing(edit.Path); rerr == nil {
				if _, lerr := os.Lstat(liveAbs); lerr == nil {
					return cleanupOnErr(fmt.Errorf("create target %q already exists in workspace", edit.Path))
				}
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return cleanupOnErr(fmt.Errorf("create staging parent dir for %q: %w", edit.Path, err))
			}
			if err := writeNewFileExclusive(dst, []byte(edit.Content), 0o600); err != nil {
				return cleanupOnErr(fmt.Errorf("stage created file %q: %w", edit.Path, err))
			}

		case "modify":
			perm := fs.FileMode(0o600)
			if linfo, lerr := os.Lstat(dst); lerr == nil {
				if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
					return cleanupOnErr(fmt.Errorf("staged modify target %q is not a regular file", edit.Path))
				}
				if linfo.Mode()&0o111 != 0 {
					perm = 0o700
				}
			} else if errors.Is(lerr, os.ErrNotExist) {
				if _, herr := sb.HashWorkspaceFile(edit.Path); herr != nil {
					return cleanupOnErr(fmt.Errorf("modify target %q does not exist: %w", edit.Path, herr))
				}
				if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
					return cleanupOnErr(fmt.Errorf("create staging parent dir for %q: %w", edit.Path, err))
				}
			} else {
				return cleanupOnErr(lerr)
			}
			if err := writeFileAtomic(dst, []byte(edit.Content), perm, true); err != nil {
				return cleanupOnErr(fmt.Errorf("stage modified file %q: %w", edit.Path, err))
			}

		case "delete":
			linfo, lerr := os.Lstat(dst)
			if lerr == nil {
				if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
					return cleanupOnErr(fmt.Errorf("staged delete target %q is not a regular file", edit.Path))
				}
				if err := os.Remove(dst); err != nil {
					return cleanupOnErr(fmt.Errorf("remove staged file %q: %w", edit.Path, err))
				}
			} else if errors.Is(lerr, os.ErrNotExist) {
				if _, herr := sb.HashWorkspaceFile(edit.Path); herr != nil {
					return cleanupOnErr(fmt.Errorf("delete target %q does not exist: %w", edit.Path, herr))
				}
			} else {
				return cleanupOnErr(lerr)
			}
		}
	}

	return stagingDir, stagingTmpDir, nil
}

func validateTargetPathList(sb *Sandbox, targetPaths []string) ([]string, error) {
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}
	if len(targetPaths) == 0 {
		return nil, errors.New("target paths must not be empty")
	}
	seen := make(map[string]struct{}, len(targetPaths))
	var seenFold map[string]struct{}
	if runtime.GOOS == "windows" {
		seenFold = make(map[string]struct{}, len(targetPaths))
	}
	out := make([]string, 0, len(targetPaths))
	for i, raw := range targetPaths {
		_, relSlash, err := validateWorkspaceTargetPath(sb, raw)
		if err != nil {
			return nil, fmt.Errorf("target[%d] (%q): %w", i, raw, err)
		}
		if _, ok := seen[relSlash]; ok {
			continue
		}
		seen[relSlash] = struct{}{}
		if seenFold != nil {
			low := strings.ToLower(relSlash)
			if _, ok := seenFold[low]; ok {
				return nil, fmt.Errorf("duplicate case-folded target path %q", relSlash)
			}
			seenFold[low] = struct{}{}
		}
		out = append(out, relSlash)
	}
	sort.Strings(out)
	return out, nil
}

// CreateVerifiedBackupBundle captures the exact pre-write live state (existence, mode, bytes, and
// SHA-256) of all targetPaths into an atomically written deterministic JSON backup bundle outside
// the workspace root, returning preWriteHashes and the bundle SHA-256 digest.
func CreateVerifiedBackupBundle(sb *Sandbox, targetPaths []string, bundlePath string) (preWriteHashes map[string]string, bundleSHA256 string, err error) {
	if sb == nil {
		return nil, "", errors.New("sandbox is nil")
	}
	if strings.TrimSpace(bundlePath) == "" {
		return nil, "", errors.New("bundle_path is required")
	}
	if strings.ContainsRune(bundlePath, 0) {
		return nil, "", errors.New("bundle_path contains invalid NUL byte")
	}

	absBundle, canonBundle, err := resolveFileTargetAllowMissingNoSymlinks(bundlePath, "bundle_path")
	if err != nil {
		return nil, "", err
	}
	if pathutil.IsWithinCanonicalRoot(sb.Root(), canonBundle) || pathutil.IsWithinCanonicalRoot(sb.Root(), absBundle) {
		return nil, "", fmt.Errorf("bundle_path %q must be outside workspace root", bundlePath)
	}

	normTargets, err := validateTargetPathList(sb, targetPaths)
	if err != nil {
		return nil, "", err
	}

	preWriteHashes = make(map[string]string, len(normTargets))
	entries := make([]backupBundleEntry, 0, len(normTargets))

	for _, relSlash := range normTargets {
		absPath, _, _, err := sb.resolveSafePathAllowMissing(relSlash)
		if err != nil {
			return nil, "", err
		}
		linfo, lerr := os.Lstat(absPath)
		switch {
		case lerr == nil:
			if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
				return nil, "", fmt.Errorf("access denied: backup target %q is a symlink, directory, or non-regular file", relSlash)
			}
			data, shaHex, _, info, rerr := sb.ReadWorkspaceBytes(relSlash)
			if rerr != nil {
				return nil, "", fmt.Errorf("read backup target %q: %w", relSlash, rerr)
			}
			preWriteHashes[relSlash] = shaHex
			entries = append(entries, backupBundleEntry{
				Path:          relSlash,
				Existed:       true,
				SHA256:        shaHex,
				Perm:          uint32(info.Mode().Perm()),
				ContentBase64: base64.StdEncoding.EncodeToString(data),
			})
		case errors.Is(lerr, os.ErrNotExist):
			preWriteHashes[relSlash] = AbsentFileHashMarker
			entries = append(entries, backupBundleEntry{
				Path:    relSlash,
				Existed: false,
				SHA256:  AbsentFileHashMarker,
			})
		default:
			return nil, "", lerr
		}
	}

	bundle := verifiedBackupBundle{
		Version: backupBundleVersion,
		Entries: entries,
	}
	bundleBytes, err := json.Marshal(bundle)
	if err != nil {
		return nil, "", fmt.Errorf("marshal backup bundle: %w", err)
	}
	bundleSHA256 = types.SHA256Hex(bundleBytes)

	if err := os.MkdirAll(filepath.Dir(absBundle), 0o700); err != nil {
		return nil, "", fmt.Errorf("create backup bundle directory: %w", err)
	}
	if _, err := validateRealDirectory(filepath.Dir(absBundle), "backup_bundle_dir"); err != nil {
		return nil, "", err
	}
	if err := writeFileAtomic(absBundle, bundleBytes, 0o600, true); err != nil {
		return nil, "", fmt.Errorf("write backup bundle %q: %w", bundlePath, err)
	}
	return preWriteHashes, bundleSHA256, nil
}

func resolveFileTargetAllowMissingNoSymlinks(rawPath, label string) (absClean, canonPath string, err error) {
	abs, err := filepath.Abs(filepath.FromSlash(rawPath))
	if err != nil {
		return "", "", fmt.Errorf("resolve %s %q: %w", label, rawPath, err)
	}
	abs = filepath.Clean(abs)
	if info, lerr := os.Lstat(abs); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("access denied: %s %q is a symlink", label, rawPath)
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return "", "", fmt.Errorf("%s %q exists and is not a regular file", label, rawPath)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", "", lerr
	}

	_, canonParent, err := resolvePathAllowMissingNoSymlinks(filepath.Dir(abs), label+"_dir")
	if err != nil {
		return "", "", err
	}
	return abs, filepath.Clean(filepath.Join(canonParent, filepath.Base(abs))), nil
}

func ensureSafeWorkspaceParentDirs(sb *Sandbox, relSlash string) error {
	dirSlash := path.Dir(relSlash)
	if dirSlash == "." || dirSlash == "" {
		return nil
	}
	cur := sb.Root()
	curRel := ""
	for _, seg := range strings.Split(dirSlash, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." || strings.EqualFold(seg, ".git") {
			return fmt.Errorf("access denied: invalid parent directory segment %q in %q", seg, relSlash)
		}
		if curRel == "" {
			curRel = seg
		} else {
			curRel += "/" + seg
		}
		if sb.IsSensitivePath(curRel) {
			return fmt.Errorf("access denied: parent %q matches sensitive file denylist", curRel)
		}
		cur = filepath.Join(cur, seg)
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 || info.Mode().Type() != fs.ModeDir {
				return fmt.Errorf("access denied: parent %q is a symlink or non-directory", curRel)
			}
			continue
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}
		if merr := os.Mkdir(cur, 0o755); merr != nil {
			return fmt.Errorf("create directory %q: %w", curRel, merr)
		}
		postInfo, perr := os.Lstat(cur)
		if perr != nil {
			return perr
		}
		if postInfo.Mode()&os.ModeSymlink != 0 || postInfo.Mode().Type() != fs.ModeDir {
			return fmt.Errorf("access denied: created parent %q is not a real directory", curRel)
		}
	}
	return sb.verifyCanonicalSegmentsNoSymlink(cur)
}

// ComputeExpectedPostWriteModes inspects live target paths in sb before promotion writes and
// returns the effective permission bits (mode & 0o777) that ApplyEditsToWorkspaceAtomic will leave
// on each non-delete regular target file (process-umask-applied 0o644 for creates on Unix or
// 0o644 on Windows, and preserved perm for modifies).
func ComputeExpectedPostWriteModes(sb *Sandbox, normEdits []types.FileEditOp) (map[string]uint32, error) {
	validated, _, err := ValidateAndNormalizeFileEdits(sb, normEdits)
	if err != nil {
		return nil, err
	}

	expectedModes := make(map[string]uint32, len(validated))
	var createMode uint32
	var createModeProbed bool
	for _, edit := range validated {
		absPath, relSlash, err := validateWorkspaceTargetPath(sb, edit.Path)
		if err != nil {
			return nil, err
		}
		linfo, lerr := os.Lstat(absPath)
		switch edit.Action {
		case "create":
			if lerr == nil {
				return nil, fmt.Errorf("create target %q already exists", relSlash)
			}
			if !errors.Is(lerr, os.ErrNotExist) {
				return nil, lerr
			}
			if !createModeProbed {
				createMode, err = probeEffectiveCreateMode(0o644)
				if err != nil {
					return nil, err
				}
				createModeProbed = true
			}
			expectedModes[relSlash] = createMode

		case "modify", "delete":
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					return nil, fmt.Errorf("%s target %q does not exist", edit.Action, relSlash)
				}
				return nil, lerr
			}
			if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
				return nil, fmt.Errorf("access denied: target %q is a symlink, directory, or non-regular file", relSlash)
			}
			if edit.Action == "modify" {
				perm := linfo.Mode().Perm()
				if perm == 0 {
					perm = 0o644
				}
				expectedModes[relSlash] = uint32(perm) & 0o777
			}
		}
	}
	return expectedModes, nil
}

// probeEffectiveCreateMode returns the file permission bits that creating a new file with
// OpenFile(O_CREATE|O_EXCL, baseMode) actually produces under the current process umask on Unix
// without mutating process-wide umask or the target workspace.
func probeEffectiveCreateMode(baseMode fs.FileMode) (uint32, error) {
	if runtime.GOOS == "windows" {
		return uint32(baseMode) & 0o777, nil
	}
	f, probePath, err := createTempExclusive(os.TempDir(), ".cv-umask-probe-", baseMode)
	if err != nil {
		return 0, fmt.Errorf("probe process umask mode: %w", err)
	}
	info, statErr := f.Stat()
	closeErr := f.Close()
	removeErr := os.Remove(probePath)
	if statErr != nil {
		return 0, fmt.Errorf("stat umask probe file: %w", statErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close umask probe file: %w", closeErr)
	}
	if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return 0, fmt.Errorf("remove umask probe file: %w", removeErr)
	}
	return uint32(info.Mode().Perm()) & 0o777, nil
}

// ApplyEditsToWorkspaceAtomic verifies every target path's live state matches expectedPreWriteHashes
// before writing any byte, and then atomically applies creates, modifications, and deletions to sb.Root().
func ApplyEditsToWorkspaceAtomic(sb *Sandbox, normEdits []types.FileEditOp, expectedPreWriteHashes map[string]string) error {
	validated, _, err := ValidateAndNormalizeFileEdits(sb, normEdits)
	if err != nil {
		return err
	}
	if len(expectedPreWriteHashes) == 0 {
		return errors.New("expected_pre_write_hashes must not be empty")
	}

	type preflightInfo struct {
		absPath string
		perm    fs.FileMode
	}
	preflight := make(map[string]preflightInfo, len(validated))

	// Phase 1: pre-flight verification before touching ANY byte in workspace.
	for _, edit := range validated {
		expHash, ok := expectedPreWriteHashes[edit.Path]
		if !ok || expHash == "" {
			return fmt.Errorf("missing expected pre-write hash for %q", edit.Path)
		}
		absPath, relSlash, err := validateWorkspaceTargetPath(sb, edit.Path)
		if err != nil {
			return err
		}
		linfo, lerr := os.Lstat(absPath)
		switch {
		case lerr == nil:
			if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
				return fmt.Errorf("access denied: target %q is a symlink, directory, or non-regular file", relSlash)
			}
			if edit.Action == "create" {
				return fmt.Errorf("pre-flight failed: create target %q already exists", relSlash)
			}
			_, liveSHA, _, info, rerr := sb.ReadWorkspaceBytes(relSlash)
			if rerr != nil {
				return fmt.Errorf("pre-flight read %q: %w", relSlash, rerr)
			}
			if liveSHA != expHash {
				return fmt.Errorf("pre-flight hash mismatch for %q: expected %s, got %s", relSlash, expHash, liveSHA)
			}
			preflight[relSlash] = preflightInfo{absPath: absPath, perm: info.Mode().Perm()}

		case errors.Is(lerr, os.ErrNotExist):
			if edit.Action == "modify" || edit.Action == "delete" {
				return fmt.Errorf("pre-flight failed: %s target %q does not exist", edit.Action, relSlash)
			}
			if expHash != AbsentFileHashMarker {
				return fmt.Errorf("pre-flight hash mismatch for absent %q: expected %s", relSlash, expHash)
			}
			preflight[relSlash] = preflightInfo{absPath: absPath, perm: 0o644}

		default:
			return lerr
		}
	}

	// Phase 2: apply validated edits atomically.
	for _, edit := range validated {
		if _, _, err := validateWorkspaceTargetPath(sb, edit.Path); err != nil {
			return err
		}
		pf := preflight[edit.Path]
		switch edit.Action {
		case "create", "modify":
			if err := ensureSafeWorkspaceParentDirs(sb, edit.Path); err != nil {
				return err
			}
			if edit.Action == "create" {
				if _, lerr := os.Lstat(pf.absPath); lerr == nil {
					return fmt.Errorf("create target %q appeared concurrently before write", edit.Path)
				} else if !errors.Is(lerr, os.ErrNotExist) {
					return lerr
				}
			}
			perm := pf.perm
			if perm == 0 {
				perm = 0o644
			}
			preserveExplicitMode := edit.Action == "modify"
			if err := writeFileAtomic(pf.absPath, []byte(edit.Content), perm, preserveExplicitMode); err != nil {
				return fmt.Errorf("apply %s on %q: %w", edit.Action, edit.Path, err)
			}

		case "delete":
			linfo, lerr := os.Lstat(pf.absPath)
			if lerr != nil {
				return fmt.Errorf("delete %q lstat: %w", edit.Path, lerr)
			}
			if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
				return fmt.Errorf("access denied: delete target %q is not a regular file", edit.Path)
			}
			if err := sb.verifyCanonicalSegmentsNoSymlink(pf.absPath); err != nil {
				return err
			}
			if err := os.Remove(pf.absPath); err != nil {
				return fmt.Errorf("delete %q: %w", edit.Path, err)
			}
		}
	}
	return nil
}

var promotionTargetModeConflictFn = defaultPromotionTargetModeConflict

// classifyModeConflict reports whether expected and live POSIX permission bits (masked to 0o777) differ.
func classifyModeConflict(expectedMode, liveMode uint32) bool {
	return (expectedMode & 0o777) != (liveMode & 0o777)
}

// classifyWindowsReadOnlyConflict reports whether the Windows owner-write bit (0o200),
// which Go's os.Lstat uses to represent the Windows read-only attribute (0o666 vs 0o444), differs.
func classifyWindowsReadOnlyConflict(expectedMode, liveMode uint32) bool {
	return (expectedMode & 0o200) != (liveMode & 0o200)
}

func defaultPromotionTargetModeConflict(expectedMode uint32, liveInfo fs.FileInfo) bool {
	if liveInfo == nil {
		return false
	}
	liveMode := uint32(liveInfo.Mode().Perm())
	if runtime.GOOS == "windows" {
		// Windows os.Lstat exposes the read-only attribute via the owner-write bit (0o200):
		// writable files report 0o666 and read-only files report 0o444.
		return classifyWindowsReadOnlyConflict(expectedMode, liveMode)
	}
	return classifyModeConflict(expectedMode, liveMode)
}

// ClassifyPromotionTargets inspects each target path in intent and classifies its live state
// as UNCHANGED, APPLIED, or CONFLICTED relative to pre-write and expected post-write hashes
// (plus expected post-write file modes when recorded).
func ClassifyPromotionTargets(sb *Sandbox, intent types.PromotionIntent) ([]types.PromotionRecoveryEntry, error) {
	if sb == nil {
		return nil, errors.New("sandbox is nil")
	}
	targets, err := validateTargetPathList(sb, intent.TargetFiles)
	if err != nil {
		return nil, err
	}

	entries := make([]types.PromotionRecoveryEntry, 0, len(targets))
	for _, relSlash := range targets {
		preSHA := intent.PreWriteHashes[relSlash]
		postSHA := intent.ExpectedPostWriteHashes[relSlash]
		if preSHA == "" || postSHA == "" {
			return nil, fmt.Errorf("promotion intent missing pre/post hash for %q", relSlash)
		}

		absPath, _, _, err := sb.resolveSafePathAllowMissing(relSlash)
		if err != nil {
			return nil, err
		}
		var liveSHA string
		var liveRegular bool
		linfo, lerr := os.Lstat(absPath)
		switch {
		case errors.Is(lerr, os.ErrNotExist):
			liveSHA = AbsentFileHashMarker
		case lerr == nil:
			if linfo.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("access denied: live target %q is a symlink", relSlash)
			}
			if linfo.IsDir() {
				if linfo.Mode().Type() != fs.ModeDir {
					return nil, fmt.Errorf("access denied: live target %q is a symlink, reparse point, or non-directory", relSlash)
				}
				// Directory replacing a promoted target file classifies as CONFLICTED without traversing
				// or modifying its contents so rollback can restore other targets and preserve it.
				liveSHA = DirectoryFileHashMarker
			} else {
				if !linfo.Mode().IsRegular() {
					return nil, fmt.Errorf("access denied: live target %q is not a regular file", relSlash)
				}
				liveSHA, err = sb.HashWorkspaceFile(relSlash)
				if err != nil {
					return nil, fmt.Errorf("hash live target %q: %w", relSlash, err)
				}
				liveRegular = true
			}
		default:
			return nil, lerr
		}

		var classification string
		switch {
		case liveSHA == DirectoryFileHashMarker:
			classification = "CONFLICTED"
		case liveSHA == preSHA:
			classification = "UNCHANGED"
		case liveSHA == postSHA || (postSHA == DeletedFileHashMarker && liveSHA == AbsentFileHashMarker):
			classification = "APPLIED"
			// Require both content and file mode to match before treating a live regular file as
			// APPLIED. Older persisted intents without ExpectedPostWriteModes (or missing the target
			// key) explicitly fall back to content-hash matching for backward compatibility.
			if liveRegular && intent.ExpectedPostWriteModes != nil {
				if expMode, hasMode := intent.ExpectedPostWriteModes[relSlash]; hasMode && promotionTargetModeConflictFn(expMode, linfo) {
					classification = "CONFLICTED"
				}
			}
		default:
			classification = "CONFLICTED"
		}

		entries = append(entries, types.PromotionRecoveryEntry{
			Path:            relSlash,
			Classification:  classification,
			PreWriteSHA:     preSHA,
			ExpectedPostSHA: postSHA,
			LiveSHA:         liveSHA,
		})
	}
	return entries, nil
}

func readVerifiedBackupBundle(intent types.PromotionIntent) (map[string]backupBundleEntry, map[string][]byte, error) {
	if strings.TrimSpace(intent.BackupBundlePath) == "" {
		return nil, nil, errors.New("promotion intent missing backup_bundle_path")
	}
	if strings.TrimSpace(intent.BackupBundleSHA256) == "" {
		return nil, nil, errors.New("promotion intent missing backup_bundle_sha256")
	}
	if strings.ContainsRune(intent.BackupBundlePath, 0) {
		return nil, nil, errors.New("backup_bundle_path contains invalid NUL byte")
	}

	absBundle, err := filepath.Abs(filepath.FromSlash(intent.BackupBundlePath))
	if err != nil {
		return nil, nil, fmt.Errorf("resolve backup bundle path: %w", err)
	}
	absBundle = filepath.Clean(absBundle)
	if _, err := validateRealDirectory(filepath.Dir(absBundle), "backup_bundle_dir"); err != nil {
		return nil, nil, err
	}

	linfo, err := os.Lstat(absBundle)
	if err != nil {
		return nil, nil, fmt.Errorf("stat backup bundle %q: %w", intent.BackupBundlePath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("access denied: backup bundle %q is a symlink or non-regular file", intent.BackupBundlePath)
	}

	f, err := os.Open(absBundle)
	if err != nil {
		return nil, nil, fmt.Errorf("open backup bundle %q: %w", intent.BackupBundlePath, err)
	}
	defer f.Close()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(linfo, fdInfo) || fdInfo.IsDir() || !fdInfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("access denied: backup bundle %q changed concurrently during open", intent.BackupBundlePath)
	}

	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, fmt.Errorf("read backup bundle %q: %w", intent.BackupBundlePath, err)
	}
	actualSHA := types.SHA256Hex(raw)
	if actualSHA != intent.BackupBundleSHA256 {
		return nil, nil, fmt.Errorf("backup bundle SHA-256 mismatch: expected %s, got %s", intent.BackupBundleSHA256, actualSHA)
	}

	var bundle verifiedBackupBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, nil, fmt.Errorf("decode backup bundle: %w", err)
	}
	if bundle.Version != backupBundleVersion {
		return nil, nil, fmt.Errorf("unsupported backup bundle version %d", bundle.Version)
	}

	byPath := make(map[string]backupBundleEntry, len(bundle.Entries))
	decoded := make(map[string][]byte, len(bundle.Entries))
	for _, entry := range bundle.Entries {
		if entry.Path == "" {
			return nil, nil, errors.New("backup bundle contains entry with empty path")
		}
		if _, dup := byPath[entry.Path]; dup {
			return nil, nil, fmt.Errorf("backup bundle contains duplicate entry %q", entry.Path)
		}
		if !entry.Existed {
			if entry.SHA256 != AbsentFileHashMarker {
				return nil, nil, fmt.Errorf("backup bundle entry %q marked absent has invalid sha256 %q", entry.Path, entry.SHA256)
			}
			byPath[entry.Path] = entry
			continue
		}
		rawBytes, decErr := base64.StdEncoding.DecodeString(entry.ContentBase64)
		if decErr != nil {
			return nil, nil, fmt.Errorf("backup bundle entry %q base64 decode: %w", entry.Path, decErr)
		}
		if types.SHA256Hex(rawBytes) != entry.SHA256 {
			return nil, nil, fmt.Errorf("backup bundle entry %q content SHA-256 mismatch", entry.Path)
		}
		byPath[entry.Path] = entry
		decoded[entry.Path] = rawBytes
	}
	return byPath, decoded, nil
}

// RollbackFromVerifiedBackupBundle verifies the backup bundle SHA-256, classifies all target files,
// restores every APPLIED target to its exact pre-write state, leaves UNCHANGED targets untouched,
// and never overwrites CONFLICTED targets (returning hasConflicts=true when any conflict exists).
func RollbackFromVerifiedBackupBundle(sb *Sandbox, intent types.PromotionIntent) ([]types.PromotionRecoveryEntry, bool, error) {
	if sb == nil {
		return nil, false, errors.New("sandbox is nil")
	}
	byPath, decoded, err := readVerifiedBackupBundle(intent)
	if err != nil {
		return nil, false, err
	}

	entries, err := ClassifyPromotionTargets(sb, intent)
	if err != nil {
		return nil, false, err
	}

	if len(byPath) != len(entries) {
		return nil, false, fmt.Errorf("backup bundle entry count (%d) does not match intent targets (%d)", len(byPath), len(entries))
	}
	for _, e := range entries {
		bEntry, ok := byPath[e.Path]
		if !ok {
			return nil, false, fmt.Errorf("backup bundle missing target entry %q", e.Path)
		}
		if bEntry.SHA256 != e.PreWriteSHA {
			return nil, false, fmt.Errorf("backup bundle entry %q hash (%s) disagrees with intent pre-write hash (%s)", e.Path, bEntry.SHA256, e.PreWriteSHA)
		}
	}

	hasConflicts := false
	for _, e := range entries {
		if e.Classification == "CONFLICTED" {
			hasConflicts = true
			continue
		}
		if e.Classification != "APPLIED" {
			continue
		}

		bEntry := byPath[e.Path]
		absPath, _, err := validateWorkspaceTargetPath(sb, e.Path)
		if err != nil {
			return nil, hasConflicts, err
		}

		if !bEntry.Existed {
			linfo, lerr := os.Lstat(absPath)
			if lerr == nil {
				if linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
					return nil, hasConflicts, fmt.Errorf("access denied: rollback remove target %q is not a regular file", e.Path)
				}
				if err := sb.verifyCanonicalSegmentsNoSymlink(absPath); err != nil {
					return nil, hasConflicts, err
				}
				if err := os.Remove(absPath); err != nil {
					return nil, hasConflicts, fmt.Errorf("rollback remove %q: %w", e.Path, err)
				}
			} else if !errors.Is(lerr, os.ErrNotExist) {
				return nil, hasConflicts, lerr
			}
			continue
		}

		if err := ensureSafeWorkspaceParentDirs(sb, e.Path); err != nil {
			return nil, hasConflicts, err
		}
		perm := fs.FileMode(bEntry.Perm) & fs.ModePerm
		if perm == 0 {
			perm = 0o644
		}
		if err := writeFileAtomic(absPath, decoded[e.Path], perm, true); err != nil {
			return nil, hasConflicts, fmt.Errorf("rollback restore %q: %w", e.Path, err)
		}
	}

	return entries, hasConflicts, nil
}

func createTempExclusive(dir, prefix string, perm fs.FileMode) (*os.File, string, error) {
	var rnd [8]byte
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := fmt.Sprintf("%s%d-%s.tmp", prefix, os.Getpid(), hex.EncodeToString(rnd[:]))
		tmpPath := filepath.Join(dir, name)
		f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
		if err == nil {
			return f, tmpPath, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("failed to allocate unique temp file in %q", dir)
}

func writeNewFileExclusive(dst string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(dst)
		return err
	}
	return f.Close()
}

func writeFileAtomic(dst string, data []byte, perm fs.FileMode, preserveExplicitMode bool) error {
	if perm == 0 {
		perm = 0o644
	}
	dir := filepath.Dir(dst)
	f, tmpPath, err := createTempExclusive(dir, ".cv-atomic-", perm)
	if err != nil {
		return err
	}
	cleanupTmp := func() {
		_ = os.Remove(tmpPath)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanupTmp()
		return err
	}
	// Preserve explicit permissions when modifying or restoring an existing file on Unix;
	// for newly created files (preserveExplicitMode == false), honor the kernel-applied
	// process umask from OpenFile without overriding it via f.Chmod.
	if preserveExplicitMode && runtime.GOOS != "windows" {
		if err := f.Chmod(perm & fs.ModePerm); err != nil {
			_ = f.Close()
			cleanupTmp()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanupTmp()
		return err
	}
	if err := f.Close(); err != nil {
		cleanupTmp()
		return err
	}

	if err := renameAtomicWithRetry(tmpPath, dst); err != nil {
		cleanupTmp()
		return err
	}

	if runtime.GOOS != "windows" {
		if d, derr := os.Open(dir); derr == nil {
			syncErr := d.Sync()
			closeErr := d.Close()
			if syncErr != nil &&
				!errors.Is(syncErr, syscall.EINVAL) &&
				!errors.Is(syncErr, syscall.EROFS) &&
				!errors.Is(syncErr, syscall.ENOTSUP) {
				return fmt.Errorf("sync dir %s: %w", dir, syncErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close dir %s: %w", dir, closeErr)
			}
		}
	}
	return nil
}

func renameAtomicWithRetry(src, dst string) error {
	var lastErr error
	attempts := 1
	if runtime.GOOS == "windows" {
		attempts = 16
	}
	for i := 0; i < attempts; i++ {
		err := os.Rename(src, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if runtime.GOOS != "windows" {
			break
		}
		if !os.IsPermission(err) && !errors.Is(err, syscall.Errno(32)) && !errors.Is(err, syscall.Errno(5)) {
			break
		}
		if i < attempts-1 {
			delay := time.Duration(i+1) * 5 * time.Millisecond
			if delay > 25*time.Millisecond {
				delay = 25 * time.Millisecond
			}
			time.Sleep(delay)
		}
	}
	return lastErr
}
