package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/pathutil"
	"crossverify/internal/types"
)

const (
	// WorkspaceFingerprintV2Prefix identifies v2 streaming workspace fingerprints.
	WorkspaceFingerprintV2Prefix = "v2:"

	defaultFingerprintMaxNonGitFiles = 50000
	defaultFingerprintMaxNonGitBytes = int64(1 << 30) // 1 GiB
	fingerprintStreamBufBytes        = 64 * 1024
)

var (
	errNonGitFileBudgetExceeded = errors.New("workspace tree exceeds file limit for non-git fingerprinting")
	errNonGitByteBudgetExceeded = errors.New("workspace tree exceeds byte limit for non-git fingerprinting")
)

// IsFingerprintBudgetExceeded reports whether err was caused by exceeding the bounded
// file or byte limits during workspace fingerprinting.
func IsFingerprintBudgetExceeded(err error) bool {
	return errors.Is(err, errNonGitFileBudgetExceeded) || errors.Is(err, errNonGitByteBudgetExceeded)
}

// IsV2WorkspaceFingerprint reports whether sha carries the v2 workspace fingerprint prefix.
func IsV2WorkspaceFingerprint(sha string) bool {
	return strings.HasPrefix(strings.TrimSpace(sha), WorkspaceFingerprintV2Prefix)
}

// WorkspaceFingerprintOptions configures v2 workspace fingerprinting.
type WorkspaceFingerprintOptions struct {
	ExcludeSensitive bool
	MaxNonGitFiles   int
	MaxNonGitBytes   int64
	ExcludePath      func(relSlash string) bool
}

// WorkspaceFileSnapshot holds a v2 workspace fingerprint and optional per-file hash inventory.
// FileHashes strictly contains materializable regular working-tree files present on disk;
// MetadataHashes records non-materializable Git/tree metadata entries (160000 gitlinks,
// 120000 symlinks, and sparse-checkout skip-worktree entries) that still contribute to Fingerprint.
type WorkspaceFileSnapshot struct {
	Fingerprint             string            `json:"fingerprint"`
	LegacySparseFingerprint string            `json:"legacy_sparse_fingerprint,omitempty"`
	FileHashes              map[string]string `json:"file_hashes,omitempty"`
	MetadataHashes          map[string]string `json:"metadata_hashes,omitempty"`
	FileCount               int               `json:"file_count"`
	UsedGitFastPath         bool              `json:"used_git_fast_path"`
}

type fingerprintEntry struct {
	rel          string
	mode         string
	hash         string
	metadataOnly bool
	sparse       bool
}

type fingerprintStatusMarker struct {
	rel  string
	line string
}

type gitIndexStageEntry struct {
	mode            string
	oid             string
	unmerged        bool
	skipWorktree    bool
	assumeUnchanged bool
}

type gitPorcelainZEntry struct {
	statusCode string
	newPath    string
	oldPath    string
}

// ComputeWorkspaceFingerprint computes a deterministic "v2:<sha256>" fingerprint of the
// sandbox workspace using a Git-backed streaming fast path when s.root is a Git repository
// top-level, or a bounded streaming directory walk fallback otherwise.
func (s *Sandbox) ComputeWorkspaceFingerprint(opts WorkspaceFingerprintOptions) (string, error) {
	snap, err := s.computeWorkspaceSnapshotV2(context.Background(), opts, false)
	if err != nil {
		return "", err
	}
	return snap.Fingerprint, nil
}

// ComputeWorkspaceFileSnapshotV2 computes a deterministic "v2:<sha256>" workspace snapshot
// including per-file hashes ("git:<blobOID>" for clean tracked files, or live SHA-256 hex
// for dirty, untracked, and non-Git regular files).
func (s *Sandbox) ComputeWorkspaceFileSnapshotV2(opts WorkspaceFingerprintOptions) (*WorkspaceFileSnapshot, error) {
	return s.computeWorkspaceSnapshotV2(context.Background(), opts, true)
}

func (s *Sandbox) computeWorkspaceSnapshotV2(ctx context.Context, opts WorkspaceFingerprintOptions, captureFileHashes bool) (*WorkspaceFileSnapshot, error) {
	if s == nil {
		return nil, errors.New("sandbox is nil")
	}
	if strings.TrimSpace(s.root) == "" {
		return nil, errors.New("sandbox root is empty")
	}
	if s.isGitRepoTopLevel(ctx) {
		return s.computeGitWorkspaceSnapshotV2(ctx, opts, captureFileHashes)
	}
	return s.computeNonGitWorkspaceSnapshotV2(opts, captureFileHashes)
}

func (s *Sandbox) isGitRepoTopLevel(ctx context.Context) bool {
	out, _, code, err := s.runGit(ctx, "rev-parse", "--show-toplevel")
	if err != nil || code != 0 {
		return false
	}
	top := strings.TrimSpace(out)
	if top == "" {
		return false
	}
	topNative := filepath.Clean(filepath.FromSlash(top))
	if evalTop, eerr := filepath.EvalSymlinks(topNative); eerr == nil {
		topNative = filepath.Clean(evalTop)
	}
	rootNative := filepath.Clean(s.root)
	if evalRoot, eerr := filepath.EvalSymlinks(rootNative); eerr == nil {
		rootNative = filepath.Clean(evalRoot)
	}
	fiTop, errTop := os.Stat(topNative)
	fiRoot, errRoot := os.Stat(rootNative)
	if errTop != nil || errRoot != nil {
		return false
	}
	return os.SameFile(fiTop, fiRoot)
}

func (s *Sandbox) computeGitWorkspaceSnapshotV2(ctx context.Context, opts WorkspaceFingerprintOptions, captureFileHashes bool) (*WorkspaceFileSnapshot, error) {
	lsOut, lsErrOut, lsCode, lsErr := s.runGit(ctx, "ls-files", "--stage", "-v", "-z")
	if lsErr != nil || lsCode != 0 {
		return nil, fmt.Errorf("git ls-files --stage -v -z failed (code=%d): %v (%s)", lsCode, lsErr, strings.TrimSpace(lsErrOut))
	}
	indexEntries, err := parseGitLsFilesStageZ(lsOut)
	if err != nil {
		return nil, err
	}

	stOut, stErrOut, stCode, stErr := s.runGit(ctx, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=dirty")
	if stErr != nil || stCode != 0 {
		return nil, fmt.Errorf("git status --porcelain=v1 -z failed (code=%d): %v (%s)", stCode, stErr, strings.TrimSpace(stErrOut))
	}
	statusList, err := parseGitStatusPorcelainZ(stOut)
	if err != nil {
		return nil, err
	}

	statusCodesByPath := make(map[string][]string, len(statusList))
	renamedFrom := make(map[string]string)
	for _, st := range statusList {
		if st.statusCode == "!!" {
			continue
		}
		if st.oldPath != "" {
			oldRel := cleanGitRelPath(st.oldPath, true)
			if oldRel == "" {
				return nil, fmt.Errorf("invalid git status source path %q", st.oldPath)
			}
			if st.statusCode[0] == 'R' || st.statusCode[1] == 'R' {
				renamedFrom[oldRel] = st.statusCode
			}
		}
		newRel := cleanGitRelPath(st.newPath, true)
		if newRel == "" {
			return nil, fmt.Errorf("invalid git status path %q", st.newPath)
		}
		statusCodesByPath[newRel] = append(statusCodesByPath[newRel], st.statusCode)
	}

	entries := make([]fingerprintEntry, 0, len(indexEntries)+len(statusCodesByPath))
	var markers []fingerprintStatusMarker

	// 1. Record all clean tracked index entries in O(1) without reading file bytes.
	for rel, idxEnt := range indexEntries {
		if isGitInternalRel(rel) {
			continue
		}
		if opts.ExcludeSensitive && s.isSensitiveOrAncestor(rel) {
			continue
		}
		if opts.ExcludePath != nil && opts.ExcludePath(rel) {
			continue
		}
		if _, inStatus := statusCodesByPath[rel]; inStatus {
			continue
		}
		if idxEnt.unmerged {
			statusCodesByPath[rel] = append(statusCodesByPath[rel], "UU")
			continue
		}
		if _, wasRenamedAway := renamedFrom[rel]; wasRenamedAway {
			continue
		}
		if opts.ExcludeSensitive && idxEnt.mode == "120000" {
			continue
		}
		isNonRegularMode := idxEnt.mode == "160000" || idxEnt.mode == "120000" || idxEnt.mode == "040000"
		metadataOnly := isNonRegularMode || idxEnt.skipWorktree
		sparse := idxEnt.skipWorktree
		if !metadataOnly && idxEnt.assumeUnchanged {
			full := filepath.Join(s.root, filepath.FromSlash(rel))
			linfo, lerr := os.Lstat(full)
			if lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || linfo.IsDir() || !linfo.Mode().IsRegular() {
				metadataOnly = true
				if os.IsNotExist(lerr) {
					sparse = true
				}
			}
		}
		entries = append(entries, fingerprintEntry{
			rel:          rel,
			mode:         idxEnt.mode,
			hash:         "git:" + idxEnt.oid,
			metadataOnly: metadataOnly,
			sparse:       sparse,
		})
	}

	// 2. Record rename-source removals not already covered by another status entry (e.g. D + ??).
	for oldRel, xy := range renamedFrom {
		if isGitInternalRel(oldRel) {
			continue
		}
		if opts.ExcludeSensitive && s.isSensitiveOrAncestor(oldRel) {
			continue
		}
		if opts.ExcludePath != nil && opts.ExcludePath(oldRel) {
			continue
		}
		if _, alsoInStatus := statusCodesByPath[oldRel]; !alsoInStatus {
			markers = append(markers, fingerprintStatusMarker{
				rel:  oldRel,
				line: fmt.Sprintf("D:%s|xy:%s:from\n", oldRel, xy),
			})
		}
	}

	// 3. Process dirty, staged, deleted, unmerged, and untracked paths via Lstat + streaming hash.
	maxFiles, maxBytes := resolveNonGitLimits(opts)
	var walkedEmbeddedBytes int64
	walkedEmbeddedFiles := 0
	copyBuf := make([]byte, fingerprintStreamBufBytes)
	verifiedDirs := make(map[string]bool)

	for rel, xys := range statusCodesByPath {
		if isGitInternalRel(rel) {
			continue
		}
		if opts.ExcludeSensitive && s.isSensitiveOrAncestor(rel) {
			continue
		}
		if opts.ExcludePath != nil && opts.ExcludePath(rel) {
			continue
		}
		idxEnt, hasIdx := indexEntries[rel]
		if !hasIdx && isCrossVerifyAtomicTempFile(path.Base(rel)) {
			continue
		}
		idxTag := ""
		if hasIdx {
			idxTag = idxEnt.mode + ":" + idxEnt.oid
		}
		xyJoined := strings.Join(xys, ",")

		hasNonDelete := false
		for _, xy := range xys {
			if !isGitStatusDeletion(xy) {
				hasNonDelete = true
				break
			}
		}
		if !hasNonDelete {
			markers = append(markers, fingerprintStatusMarker{
				rel:  rel,
				line: fmt.Sprintf("D:%s|xy:%s|idx:%s\n", rel, xyJoined, idxTag),
			})
			continue
		}

		if err := verifyParentDirsNoSymlinks(s.root, rel, verifiedDirs); err != nil {
			if os.IsNotExist(err) {
				markers = append(markers, fingerprintStatusMarker{
					rel:  rel,
					line: fmt.Sprintf("D:%s|xy:%s|absent:1\n", rel, xyJoined),
				})
				continue
			}
			if opts.ExcludeSensitive {
				continue
			}
			return nil, err
		}

		full := filepath.Join(s.root, filepath.FromSlash(rel))
		if !pathutil.IsWithinCanonicalRoot(s.root, full) {
			return nil, fmt.Errorf("path %q escapes workspace root", rel)
		}
		info, lerr := os.Lstat(full)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				markers = append(markers, fingerprintStatusMarker{
					rel:  rel,
					line: fmt.Sprintf("D:%s|xy:%s|absent:1\n", rel, xyJoined),
				})
				continue
			}
			return nil, lerr
		}

		if info.Mode()&os.ModeSymlink != 0 {
			if opts.ExcludeSensitive {
				continue
			}
			target, rerr := os.Readlink(full)
			if rerr != nil {
				return nil, rerr
			}
			entries = append(entries, fingerprintEntry{
				rel:          rel,
				mode:         "120000",
				hash:         "sym:" + types.SHA256Hex([]byte(target)),
				metadataOnly: true,
			})
			markers = append(markers, fingerprintStatusMarker{
				rel:  rel,
				line: fmt.Sprintf("S:%s|xy:%s|idx:%s\n", rel, xyJoined, idxTag),
			})
			continue
		}

		if info.IsDir() {
			if hasIdx && idxEnt.mode == "160000" {
				subHash := s.hashSubmoduleHead(ctx, full)
				entries = append(entries, fingerprintEntry{
					rel:          rel,
					mode:         "160000",
					hash:         subHash,
					metadataOnly: true,
				})
				markers = append(markers, fingerprintStatusMarker{
					rel:  rel,
					line: fmt.Sprintf("S:%s|xy:%s|idx:%s\n", rel, xyJoined, idxTag),
				})
				continue
			}
			if info.Mode().Type() != fs.ModeDir {
				if opts.ExcludeSensitive {
					continue
				}
				return nil, fmt.Errorf("non-regular directory entry %q cannot be hashed", rel)
			}
			subEntries, err := s.walkDirEntriesV2(full, opts, true, maxFiles, maxBytes, &walkedEmbeddedFiles, &walkedEmbeddedBytes, copyBuf)
			if err != nil {
				return nil, err
			}
			entries = append(entries, subEntries...)
			if opts.ExcludePath == nil || len(subEntries) > 0 {
				markers = append(markers, fingerprintStatusMarker{
					rel:  rel,
					line: fmt.Sprintf("S:%s|xy:%s|dir:1\n", rel, xyJoined),
				})
			}
			continue
		}

		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("non-regular file %q cannot be hashed", rel)
		}

		shaHex, _, err := streamHashRegularFile(full, info, -1, copyBuf)
		if err != nil {
			return nil, err
		}
		mode := gitWorkingTreeFileMode(info, idxEnt.mode, hasIdx)
		entries = append(entries, fingerprintEntry{
			rel:  rel,
			mode: mode,
			hash: shaHex,
		})
		markers = append(markers, fingerprintStatusMarker{
			rel:  rel,
			line: fmt.Sprintf("S:%s|xy:%s|idx:%s\n", rel, xyJoined, idxTag),
		})
	}

	if opts.ExcludePath != nil && opts.MaxNonGitFiles > 0 && len(entries) > opts.MaxNonGitFiles {
		return nil, fmt.Errorf("%w (%d files)", errNonGitFileBudgetExceeded, opts.MaxNonGitFiles)
	}
	return finalizeWorkspaceSnapshotV2(entries, markers, captureFileHashes, true), nil
}

func (s *Sandbox) computeNonGitWorkspaceSnapshotV2(opts WorkspaceFingerprintOptions, captureFileHashes bool) (*WorkspaceFileSnapshot, error) {
	maxFiles, maxBytes := resolveNonGitLimits(opts)
	var totalBytes int64
	fileCount := 0
	copyBuf := make([]byte, fingerprintStreamBufBytes)

	entries, err := s.walkDirEntriesV2(s.root, opts, false, maxFiles, maxBytes, &fileCount, &totalBytes, copyBuf)
	if err != nil {
		return nil, err
	}
	return finalizeWorkspaceSnapshotV2(entries, nil, captureFileHashes, false), nil
}

func (s *Sandbox) walkDirEntriesV2(startDir string, opts WorkspaceFingerprintOptions, embeddedGitDir bool, maxFiles int, maxBytes int64, fileCount *int, totalBytes *int64, copyBuf []byte) ([]fingerprintEntry, error) {
	var entries []fingerprintEntry
	shouldSkipThisDir := func(relSlash, name string) bool {
		if embeddedGitDir {
			return name == ".git"
		}
		return s.shouldSkipDir(relSlash, name)
	}
	walkErr := filepath.WalkDir(startDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			if p != s.root {
				if rel, rerr := filepath.Rel(s.root, p); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
					relSlash := filepath.ToSlash(rel)
					name := filepath.Base(p)
					if d != nil && d.Name() != "" {
						name = d.Name()
					}
					if isCrossVerifyAtomicTempFile(name) || shouldSkipThisDir(relSlash, name) || (opts.ExcludeSensitive && (s.isSensitiveDirSubtree(relSlash, name) || s.isSensitiveOrAncestor(relSlash))) {
						if d != nil && d.IsDir() {
							return filepath.SkipDir
						}
						return nil
					}
				}
			}
			return werr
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

		if d.IsDir() {
			if shouldSkipThisDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			if opts.ExcludeSensitive && (s.isSensitiveDirSubtree(relSlash, d.Name()) || s.isSensitiveOrAncestor(relSlash)) {
				return filepath.SkipDir
			}
			dirInfo, lerr := os.Lstat(p)
			if lerr != nil {
				return lerr
			}
			if dirInfo.Mode()&os.ModeSymlink != 0 {
				if !opts.ExcludeSensitive {
					if *fileCount >= maxFiles {
						return fmt.Errorf("%w (%d files)", errNonGitFileBudgetExceeded, maxFiles)
					}
					target, rerr := os.Readlink(p)
					if rerr != nil {
						return rerr
					}
					*fileCount++
					entries = append(entries, fingerprintEntry{
						rel:          relSlash,
						mode:         "120000",
						hash:         "sym:" + types.SHA256Hex([]byte(target)),
						metadataOnly: true,
					})
				}
				return filepath.SkipDir
			}
			if dirInfo.Mode().Type() != fs.ModeDir {
				return filepath.SkipDir
			}
			return nil
		}

		if isGitInternalRel(relSlash) {
			return nil
		}
		if isCrossVerifyAtomicTempFile(d.Name()) {
			return nil
		}
		if opts.ExcludeSensitive && s.isSensitiveOrAncestor(relSlash) {
			return nil
		}
		if opts.ExcludePath != nil && opts.ExcludePath(relSlash) {
			return nil
		}

		linfo, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			if opts.ExcludeSensitive {
				return nil
			}
			if *fileCount >= maxFiles {
				return fmt.Errorf("%w (%d files)", errNonGitFileBudgetExceeded, maxFiles)
			}
			target, rerr := os.Readlink(p)
			if rerr != nil {
				return rerr
			}
			*fileCount++
			entries = append(entries, fingerprintEntry{
				rel:          relSlash,
				mode:         "120000",
				hash:         "sym:" + types.SHA256Hex([]byte(target)),
				metadataOnly: true,
			})
			return nil
		}
		if !linfo.Mode().IsRegular() {
			return fmt.Errorf("non-regular file %q cannot be hashed", relSlash)
		}

		if *fileCount >= maxFiles {
			return fmt.Errorf("%w (%d files)", errNonGitFileBudgetExceeded, maxFiles)
		}
		remaining := maxBytes - *totalBytes
		if remaining < 0 {
			remaining = 0
		}
		shaHex, n, serr := streamHashRegularFile(p, linfo, remaining, copyBuf)
		if serr != nil {
			if errors.Is(serr, errNonGitByteBudgetExceeded) {
				return fmt.Errorf("%w (%d bytes)", errNonGitByteBudgetExceeded, maxBytes)
			}
			return serr
		}
		*totalBytes += n
		if *totalBytes > maxBytes {
			return fmt.Errorf("%w (%d bytes)", errNonGitByteBudgetExceeded, maxBytes)
		}
		*fileCount++
		entries = append(entries, fingerprintEntry{
			rel:  relSlash,
			mode: strconv.FormatUint(uint64(linfo.Mode().Perm()), 8),
			hash: shaHex,
		})
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return entries, nil
}

func finalizeWorkspaceSnapshotV2(entries []fingerprintEntry, markers []fingerprintStatusMarker, captureFileHashes, usedGitFastPath bool) *WorkspaceFileSnapshot {
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rel < entries[j].rel
	})
	if len(entries) > 1 {
		w := 0
		for i := 0; i < len(entries); i++ {
			if w > 0 && entries[w-1].rel == entries[i].rel {
				entries[w-1] = entries[i]
				continue
			}
			entries[w] = entries[i]
			w++
		}
		entries = entries[:w]
	}

	sort.Slice(markers, func(i, j int) bool {
		if markers[i].rel != markers[j].rel {
			return markers[i].rel < markers[j].rel
		}
		return markers[i].line < markers[j].line
	})

	var fileHashes map[string]string
	var metadataHashes map[string]string
	if captureFileHashes {
		fileHashes = make(map[string]string, len(entries))
	}

	hasSparse := false
	for _, e := range entries {
		if e.sparse {
			hasSparse = true
			break
		}
	}

	h := sha256.New()
	var legacySparseH hash.Hash
	if hasSparse {
		legacySparseH = sha256.New()
	}
	for _, e := range entries {
		h.Write([]byte("F:"))
		h.Write([]byte(e.rel))
		h.Write([]byte("|m:"))
		h.Write([]byte(e.mode))
		h.Write([]byte("|h:"))
		h.Write([]byte(e.hash))
		if e.sparse {
			h.Write([]byte("|sparse:1"))
		}
		h.Write([]byte("\n"))
		if legacySparseH != nil {
			legacySparseH.Write([]byte("F:"))
			legacySparseH.Write([]byte(e.rel))
			legacySparseH.Write([]byte("|m:"))
			legacySparseH.Write([]byte(e.mode))
			legacySparseH.Write([]byte("|h:"))
			legacySparseH.Write([]byte(e.hash))
			legacySparseH.Write([]byte("\n"))
		}
		if captureFileHashes {
			if e.metadataOnly || e.mode == "160000" || e.mode == "120000" || e.mode == "040000" {
				if metadataHashes == nil {
					metadataHashes = make(map[string]string)
				}
				metadataHashes[e.rel] = e.hash
			} else {
				fileHashes[e.rel] = e.hash
			}
		}
	}
	for _, m := range markers {
		h.Write([]byte(m.line))
		if legacySparseH != nil {
			legacySparseH.Write([]byte(m.line))
		}
	}

	var legacySparseFP string
	if legacySparseH != nil {
		legacySparseFP = WorkspaceFingerprintV2Prefix + hex.EncodeToString(legacySparseH.Sum(nil))
	}

	return &WorkspaceFileSnapshot{
		Fingerprint:             WorkspaceFingerprintV2Prefix + hex.EncodeToString(h.Sum(nil)),
		LegacySparseFingerprint: legacySparseFP,
		FileHashes:              fileHashes,
		MetadataHashes:          metadataHashes,
		FileCount:               len(entries),
		UsedGitFastPath:         usedGitFastPath,
	}
}

func resolveNonGitLimits(opts WorkspaceFingerprintOptions) (int, int64) {
	maxFiles := opts.MaxNonGitFiles
	if maxFiles <= 0 {
		maxFiles = defaultFingerprintMaxNonGitFiles
	}
	maxBytes := opts.MaxNonGitBytes
	if maxBytes <= 0 {
		maxBytes = defaultFingerprintMaxNonGitBytes
	}
	return maxFiles, maxBytes
}

func (s *Sandbox) isSensitiveOrAncestor(relSlash string) bool {
	norm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relSlash), "\\", "/")), "./")
	norm = strings.TrimPrefix(norm, "/")
	if norm == "" || norm == "." {
		return false
	}
	if s.IsSensitivePath(norm) {
		return true
	}
	cur := ""
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if s.IsSensitivePath(cur) {
			return true
		}
	}
	return false
}

func (s *Sandbox) hashSubmoduleHead(ctx context.Context, fullPath string) string {
	evalSub, err := filepath.EvalSymlinks(fullPath)
	if err != nil || !pathutil.IsWithinCanonicalRoot(s.root, evalSub) {
		return "gitlink:unavailable"
	}
	subSB, err := New(evalSub, nil, nil)
	if err != nil || !pathutil.IsWithinCanonicalRoot(s.root, subSB.root) {
		return "gitlink:unavailable"
	}
	out, _, code, err := subSB.runGit(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err == nil && code == 0 {
		if oid := strings.TrimSpace(out); oid != "" {
			return "git:" + oid
		}
	}
	return "gitlink:unborn"
}

func streamHashRegularFile(fullPath string, expectedInfo os.FileInfo, maxRemaining int64, buf []byte) (string, int64, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	fdInfo, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if fdInfo.IsDir() || !fdInfo.Mode().IsRegular() {
		return "", 0, fmt.Errorf("file %q changed to non-regular during read", fullPath)
	}
	if expectedInfo != nil && !os.SameFile(expectedInfo, fdInfo) {
		return "", 0, fmt.Errorf("file %q changed concurrently during read", fullPath)
	}

	h := sha256.New()
	var r io.Reader = f
	if maxRemaining >= 0 {
		r = io.LimitReader(f, maxRemaining+1)
	}
	n, err := io.CopyBuffer(h, r, buf)
	if err != nil {
		return "", n, err
	}
	if maxRemaining >= 0 && n > maxRemaining {
		return "", n, errNonGitByteBudgetExceeded
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func parseGitLsFilesStageZ(raw string) (map[string]gitIndexStageEntry, error) {
	entries := make(map[string]gitIndexStageEntry)
	pos := 0
	for pos < len(raw) {
		nul := strings.IndexByte(raw[pos:], 0)
		var rec string
		if nul < 0 {
			rec = raw[pos:]
			pos = len(raw)
		} else {
			rec = raw[pos : pos+nul]
			pos += nul + 1
		}
		if rec == "" {
			continue
		}
		tab := strings.IndexByte(rec, '\t')
		if tab <= 0 {
			return nil, fmt.Errorf("malformed git ls-files --stage -z record %q", rec)
		}
		meta := strings.Fields(rec[:tab])
		var tag, mode, oid, stage string
		switch len(meta) {
		case 4:
			tag, mode, oid, stage = meta[0], meta[1], meta[2], meta[3]
		case 3:
			mode, oid, stage = meta[0], meta[1], meta[2]
		default:
			return nil, fmt.Errorf("malformed git ls-files --stage -v -z metadata %q", rec[:tab])
		}
		rel := cleanGitRelPath(rec[tab+1:], false)
		if rel == "" {
			return nil, fmt.Errorf("invalid git ls-files path %q", rec[tab+1:])
		}
		isSkipWorktree := tag == "S" || tag == "s"
		isAssumeUnchanged := len(tag) == 1 && tag[0] >= 'a' && tag[0] <= 'z'
		prev, exists := entries[rel]
		entries[rel] = gitIndexStageEntry{
			mode:            mode,
			oid:             oid,
			unmerged:        (exists && prev.unmerged) || stage != "0",
			skipWorktree:    (exists && prev.skipWorktree) || isSkipWorktree,
			assumeUnchanged: (exists && prev.assumeUnchanged) || isAssumeUnchanged,
		}
	}
	return entries, nil
}

func parseGitStatusPorcelainZ(raw string) ([]gitPorcelainZEntry, error) {
	var out []gitPorcelainZEntry
	nextToken := func(pos *int) (string, bool) {
		if *pos >= len(raw) {
			return "", false
		}
		nul := strings.IndexByte(raw[*pos:], 0)
		var tok string
		if nul < 0 {
			tok = raw[*pos:]
			*pos = len(raw)
		} else {
			tok = raw[*pos : *pos+nul]
			*pos += nul + 1
		}
		return tok, true
	}

	pos := 0
	for pos < len(raw) {
		tok, ok := nextToken(&pos)
		if !ok || tok == "" {
			continue
		}
		if len(tok) < 4 || tok[2] != ' ' {
			return nil, fmt.Errorf("malformed git status --porcelain=v1 -z entry %q", tok)
		}
		xy := tok[:2]
		p1 := tok[3:]
		if xy[0] == 'R' || xy[0] == 'C' || xy[1] == 'R' || xy[1] == 'C' {
			p2, ok2 := nextToken(&pos)
			if !ok2 || p2 == "" {
				return nil, fmt.Errorf("malformed git status --porcelain=v1 -z rename/copy entry %q missing source path", tok)
			}
			// In git status --porcelain=v1 -z, rename/copy field order is reversed: destination first, source second.
			out = append(out, gitPorcelainZEntry{
				statusCode: xy,
				newPath:    p1,
				oldPath:    p2,
			})
			continue
		}
		out = append(out, gitPorcelainZEntry{
			statusCode: xy,
			newPath:    p1,
		})
	}
	return out, nil
}

func cleanGitRelPath(raw string, allowTrailingSlash bool) string {
	p := filepath.ToSlash(raw)
	if allowTrailingSlash {
		p = strings.TrimRight(p, "/")
	}
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
		return ""
	}
	if runtime.GOOS == "windows" && len(p) >= 2 && p[1] == ':' {
		return ""
	}
	if strings.ContainsRune(p, 0) {
		return ""
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return ""
		}
	}
	return p
}

func isGitInternalRel(relSlash string) bool {
	return relSlash == ".git" ||
		strings.HasPrefix(relSlash, ".git/") ||
		strings.HasSuffix(relSlash, "/.git") ||
		strings.Contains(relSlash, "/.git/")
}

func isGitStatusDeletion(xy string) bool {
	if len(xy) != 2 {
		return false
	}
	return xy == "D " || xy == "DD" || (xy[0] != 'U' && xy[1] == 'D')
}

func gitWorkingTreeFileMode(info os.FileInfo, stagedMode string, hasStaged bool) string {
	if runtime.GOOS != "windows" {
		if info.Mode()&0o111 != 0 {
			return "100755"
		}
		return "100644"
	}
	if hasStaged && (stagedMode == "100644" || stagedMode == "100755") {
		return stagedMode
	}
	return "100644"
}

func verifyParentDirsNoSymlinks(root, relSlash string, dirCache map[string]bool) error {
	dirRel := path.Dir(relSlash)
	if dirRel == "." || dirRel == "" {
		return nil
	}
	if dirCache[dirRel] {
		return nil
	}
	cur := root
	curRel := ""
	for _, seg := range strings.Split(dirRel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if curRel == "" {
			curRel = seg
		} else {
			curRel += "/" + seg
		}
		cur = filepath.Join(cur, seg)
		if dirCache[curRel] {
			continue
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode().Type() != fs.ModeDir {
			return fmt.Errorf("access denied: %q traverses a symlink or non-directory", relSlash)
		}
		dirCache[curRel] = true
	}
	return nil
}
