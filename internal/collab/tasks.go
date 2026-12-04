package collab

import (
	"crypto/sha256"
	"encoding/hex"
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

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

var (
	// ErrTaskCycle indicates a direct, self, or transitive dependency cycle in the task DAG.
	ErrTaskCycle = errors.New("improvement task dependency cycle detected")
	// ErrTaskRevisionMismatch indicates an optimistic CAS revision conflict on an ImprovementTask.
	ErrTaskRevisionMismatch = errors.New("improvement task revision mismatch")
	// ErrCallerCannotVerifyTask indicates the primary/caller attempted to self-mark VERIFIED or REGRESSED (F-010).
	ErrCallerCannotVerifyTask = errors.New("caller cannot self-mark task as VERIFIED or REGRESSED")
	// ErrSnapshotUnchanged indicates workspace implementation snapshot did not change from baseline (F-010).
	ErrSnapshotUnchanged = errors.New("workspace snapshot unchanged since baseline")
	// ErrSnapshotMaterializationMismatch indicates the materialized verification snapshot failed exact hash parity (F-010).
	ErrSnapshotMaterializationMismatch = errors.New("materialized snapshot hash mismatch")
	// ErrNotIndependentReviewer indicates a re-review model shares effective identity or family with primary/host.
	ErrNotIndependentReviewer = errors.New("re-review model is not independent from primary model")
)

// NewTaskID generates a random tsk_<12hex> improvement task identifier using crypto/rand.
func NewTaskID() string {
	return randomHexID("tsk", 6)
}

// ValidateTaskDAG validates that candidate has a non-empty ID, that every ID in
// candidate.DependsOnTaskIDs exists in existing (excluding self), and that adding
// or updating candidate introduces zero cycles (direct, self, or transitive).
func ValidateTaskDAG(existing []types.ImprovementTask, candidate types.ImprovementTask) error {
	candID := strings.TrimSpace(candidate.ID)
	if candID == "" {
		return errors.New("improvement task id is required")
	}

	nodes := make(map[string][]string, len(existing)+1)
	existingSet := make(map[string]bool, len(existing))
	for _, t := range existing {
		id := strings.TrimSpace(t.ID)
		if id == "" {
			continue
		}
		existingSet[id] = true
		deps := make([]string, 0, len(t.DependsOnTaskIDs))
		for _, rawDep := range t.DependsOnTaskIDs {
			if dep := strings.TrimSpace(rawDep); dep != "" {
				deps = append(deps, dep)
			}
		}
		nodes[id] = deps
	}

	candDeps := make([]string, 0, len(candidate.DependsOnTaskIDs))
	for _, rawDep := range candidate.DependsOnTaskIDs {
		dep := strings.TrimSpace(rawDep)
		if dep == "" {
			return fmt.Errorf("task %q contains empty dependency id", candID)
		}
		if dep == candID {
			return fmt.Errorf("%w: task %q cannot depend on itself", ErrTaskCycle, candID)
		}
		if !existingSet[dep] {
			return fmt.Errorf("task %q depends on unknown task %q", candID, dep)
		}
		candDeps = append(candDeps, dep)
	}
	nodes[candID] = candDeps

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(nodes))
	allIDs := make([]string, 0, len(nodes))
	for id := range nodes {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)

	var visit func(id string) error
	visit = func(id string) error {
		switch state[id] {
		case visiting:
			return fmt.Errorf("%w: cycle reaches task %q", ErrTaskCycle, id)
		case visited:
			return nil
		}
		state[id] = visiting
		for _, dep := range nodes[id] {
			if _, ok := nodes[dep]; !ok {
				continue
			}
			if err := visit(dep); err != nil {
				return err
			}
		}
		state[id] = visited
		return nil
	}

	for _, id := range allIDs {
		if state[id] == unvisited {
			if err := visit(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// IsCallerAllowedTaskStatus returns true ONLY for caller-settable statuses
// (OPEN, IN_PROGRESS, IMPLEMENTED, RE_REVIEW_PENDING, DEFERRED), strictly
// returning false for server-owned VERIFIED and REGRESSED (F-010).
func IsCallerAllowedTaskStatus(status types.ImprovementTaskStatus) bool {
	switch status {
	case types.TaskOpen,
		types.TaskInProgress,
		types.TaskImplemented,
		types.TaskReReviewPending,
		types.TaskDeferred:
		return true
	default:
		return false
	}
}

func normalizeCollabFamily(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "gemini", "antigravity":
		return "google"
	case "chatgpt", "codex":
		return "openai"
	case "claude":
		return "anthropic"
	default:
		return s
	}
}

var knownModelProviderPrefixes = map[string]bool{
	"anthropic":  true,
	"azure":      true,
	"bedrock":    true,
	"chatgpt":    true,
	"claude":     true,
	"codex":      true,
	"gemini":     true,
	"google":     true,
	"magpie":     true,
	"openai":     true,
	"openrouter": true,
	"vertex":     true,
}

func normalizeEffectiveModelID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if idx := strings.LastIndex(s, "/"); idx >= 0 && idx+1 < len(s) {
		s = s[idx+1:]
	}
	if colon := strings.IndexByte(s, ':'); colon > 0 && colon+1 < len(s) {
		prefix := strings.TrimSpace(s[:colon])
		if knownModelProviderPrefixes[prefix] {
			s = strings.TrimSpace(s[colon+1:])
		}
	}
	return s
}

func inferModelFamily(familyHint, providerHint, modelID string) string {
	if f := normalizeCollabFamily(familyHint); f != "" {
		return f
	}
	eff := normalizeEffectiveModelID(modelID)
	rawLower := strings.ToLower(strings.TrimSpace(modelID))
	switch {
	case strings.Contains(eff, "claude") || strings.Contains(rawLower, "anthropic/"):
		return "anthropic"
	case strings.HasPrefix(eff, "gpt-") ||
		strings.HasPrefix(eff, "o1") ||
		strings.HasPrefix(eff, "o3") ||
		strings.HasPrefix(eff, "o4") ||
		strings.Contains(eff, "codex") ||
		strings.Contains(eff, "chatgpt") ||
		strings.Contains(rawLower, "openai/") ||
		strings.Contains(rawLower, "codex/"):
		return "openai"
	case strings.Contains(eff, "gemini") || strings.Contains(eff, "antigravity") || strings.Contains(rawLower, "google/"):
		return "google"
	}

	prov := normalizeCollabFamily(providerHint)
	switch prov {
	case "anthropic", "openai", "google":
		return prov
	default:
		return ""
	}
}

// DistinctEffectiveModel verifies that reReviewModel is non-empty, distinct from
// primaryModel after normalizing provider/alias prefixes, and (when hostFamily is
// non-empty) belongs to a different family than hostFamily.
func DistinctEffectiveModel(hostFamily, primaryModel, reReviewFamily, reReviewProvider, reReviewModel string) bool {
	normReReview := normalizeEffectiveModelID(reReviewModel)
	if normReReview == "" {
		return false
	}
	normPrimary := normalizeEffectiveModelID(primaryModel)
	if normPrimary != "" && normReReview == normPrimary {
		return false
	}

	normHostFam := normalizeCollabFamily(hostFamily)
	if normHostFam != "" {
		explicitFam := normalizeCollabFamily(reReviewFamily)
		if explicitFam != "" && explicitFam == normHostFam {
			return false
		}
		inferredFam := inferModelFamily("", reReviewProvider, reReviewModel)
		if inferredFam != "" && inferredFam == normHostFam {
			return false
		}
	}
	return true
}

// MaterializedSnapshot holds an isolated temporary workspace snapshot directory
// verified against expected file hashes for server-side command execution (F-010).
type MaterializedSnapshot struct {
	Dir         string
	SnapshotSHA string
	FileHashes  map[string]string
	Cleanup     func()
}

func isWithinCanonicalRootDir(canonRoot, target string) bool {
	if canonRoot == "" || target == "" {
		return false
	}
	rootClean := filepath.Clean(canonRoot)
	candClean := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		rv := filepath.VolumeName(rootClean)
		cv := filepath.VolumeName(candClean)
		if !strings.EqualFold(rv, cv) {
			return false
		}
		rootRest := rootClean[len(rv):]
		candRest := candClean[len(cv):]
		rel, err := filepath.Rel(rootRest, candRest)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
		if fiR, errR := os.Stat(rootClean); errR == nil {
			if fiC, errC := os.Stat(candClean); errC == nil && os.SameFile(fiR, fiC) {
				return true
			}
			cur := candClean
			for {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				if fiP, errP := os.Stat(parent); errP == nil && os.SameFile(fiR, fiP) {
					return true
				}
				cur = parent
			}
		}
		return false
	}
	rel, err := filepath.Rel(rootClean, candClean)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func normalizeSnapshotRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty snapshot relative path")
	}
	native := filepath.FromSlash(trimmed)
	if filepath.IsAbs(native) {
		return "", fmt.Errorf("absolute path %q not allowed in materialized snapshot", raw)
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(slashed, "/") || (len(slashed) >= 2 && slashed[1] == ':') {
		return "", fmt.Errorf("absolute path %q not allowed in materialized snapshot", raw)
	}
	cleaned := path.Clean(slashed)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes materialized snapshot root", raw)
	}
	return cleaned, nil
}

func isSensitiveTreePath(sb *sandbox.Sandbox, relSlash string) bool {
	norm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relSlash), "\\", "/")), "./")
	if norm == "" || norm == "." {
		return false
	}
	if norm == ".git" || strings.HasPrefix(norm, ".git/") {
		return true
	}
	parts := strings.Split(norm, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".git" {
			return true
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

// MaterializeSnapshotDir copies non-sensitive regular workspace files (skipping .git,
// default/project deny_globs, and symlinks during full workspace walks) into an isolated
// temporary directory, hashes every materialized file, verifies expectedHashes (requiring
// exact full path-set + SHA-256 agreement when len(filesToCopy)==0 && expectedHashes!=nil),
// and computes composite SnapshotSHA.
func MaterializeSnapshotDir(srcRoot string, filesToCopy []string, expectedHashes map[string]string, extraDenyGlobs ...string) (*MaterializedSnapshot, error) {
	if strings.TrimSpace(srcRoot) == "" {
		return nil, errors.New("srcRoot is required")
	}
	absRoot, err := filepath.Abs(filepath.FromSlash(srcRoot))
	if err != nil {
		return nil, fmt.Errorf("resolve srcRoot: %w", err)
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve srcRoot symlinks: %w", err)
	}
	canonRoot = filepath.Clean(canonRoot)
	rootInfo, err := os.Stat(canonRoot)
	if err != nil || !rootInfo.IsDir() {
		return nil, fmt.Errorf("srcRoot %q is not a directory", srcRoot)
	}

	sb, err := sandbox.New(canonRoot, nil, extraDenyGlobs)
	if err != nil {
		return nil, fmt.Errorf("init source sandbox: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "cv-task-verify-*")
	if err != nil {
		return nil, fmt.Errorf("create materialized snapshot temp dir: %w", err)
	}
	if evalTmp, eerr := filepath.EvalSymlinks(tmpDir); eerr == nil {
		tmpDir = filepath.Clean(evalTmp)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	fail := func(cause error) (*MaterializedSnapshot, error) {
		cleanup()
		return nil, cause
	}

	const (
		maxSnapshotFiles = 5000
		maxSnapshotBytes = 100 * 1024 * 1024
	)
	var totalBytes int64
	fileHashes := make(map[string]string)

	copyRegularFile := func(relSlash, srcPath string, mode fs.FileMode) error {
		if len(fileHashes) >= maxSnapshotFiles {
			return fmt.Errorf("materialized snapshot exceeds %d files", maxSnapshotFiles)
		}
		if _, exists := fileHashes[relSlash]; exists {
			return nil
		}
		dstPath := filepath.Join(tmpDir, filepath.FromSlash(relSlash))
		if !isWithinCanonicalRootDir(tmpDir, dstPath) {
			return fmt.Errorf("path %q escapes materialized snapshot directory", relSlash)
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return fmt.Errorf("create parent dir for %q: %w", relSlash, err)
		}

		srcF, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer srcF.Close()

		perm := fs.FileMode(0o644)
		if mode&0o111 != 0 {
			perm = 0o755
		}
		dstF, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return err
		}

		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(dstF, h), io.LimitReader(srcF, sandbox.MaxReadFileBytes+1))
		closeErr := dstF.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if n > sandbox.MaxReadFileBytes {
			return fmt.Errorf("file %q exceeds maximum readable size (%d bytes)", relSlash, sandbox.MaxReadFileBytes)
		}
		totalBytes += n
		if totalBytes > maxSnapshotBytes {
			return fmt.Errorf("materialized snapshot exceeds %d bytes", maxSnapshotBytes)
		}
		fileHashes[relSlash] = hex.EncodeToString(h.Sum(nil))
		return nil
	}

	walkSubtree := func(startAbs string, strictExplicit bool) error {
		return filepath.WalkDir(startAbs, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if p == canonRoot {
				return nil
			}
			rel, rerr := filepath.Rel(canonRoot, p)
			if rerr != nil {
				return rerr
			}
			relSlash := filepath.ToSlash(rel)
			if isSensitiveTreePath(sb, relSlash) || d.Name() == ".git" {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}

			linfo, lerr := os.Lstat(p)
			if lerr != nil {
				return lerr
			}
			if linfo.Mode()&os.ModeSymlink != 0 {
				if !strictExplicit {
					// Align full workspace materialization with captureWorkspaceSnapshot by skipping symlinks.
					return nil
				}
				evalTarget, eerr := filepath.EvalSymlinks(p)
				if eerr != nil || !isWithinCanonicalRootDir(canonRoot, evalTarget) {
					return fmt.Errorf("symlink %q escapes srcRoot or cannot be resolved", relSlash)
				}
				evalRel, err := filepath.Rel(canonRoot, evalTarget)
				if err != nil {
					return err
				}
				evalRelSlash := filepath.ToSlash(evalRel)
				if isSensitiveTreePath(sb, evalRelSlash) {
					return nil
				}
				tinfo, serr := os.Stat(evalTarget)
				if serr != nil || !tinfo.Mode().IsRegular() {
					// Never recurse into symlinked directories to avoid cycles.
					return nil
				}
				return copyRegularFile(relSlash, evalTarget, tinfo.Mode())
			}

			if d.IsDir() {
				return nil
			}
			if !linfo.Mode().IsRegular() {
				return nil
			}
			return copyRegularFile(relSlash, p, linfo.Mode())
		})
	}

	if len(filesToCopy) == 0 {
		if err := walkSubtree(canonRoot, false); err != nil {
			return fail(err)
		}
	} else {
		seen := make(map[string]bool, len(filesToCopy))
		for _, raw := range filesToCopy {
			relSlash, nerr := normalizeSnapshotRelPath(raw)
			if nerr != nil {
				return fail(nerr)
			}
			if seen[relSlash] {
				continue
			}
			seen[relSlash] = true
			if isSensitiveTreePath(sb, relSlash) {
				continue
			}

			// Verify every directory traversed along relSlash is inside canonRoot and not sensitive.
			parts := strings.Split(relSlash, "/")
			skipSensitive := false
			missingIntermediate := false
			curRel := ""
			for i := 0; i < len(parts)-1; i++ {
				if curRel == "" {
					curRel = parts[i]
				} else {
					curRel += "/" + parts[i]
				}
				parentCand := filepath.Clean(filepath.Join(canonRoot, filepath.FromSlash(curRel)))
				pinfo, perr := os.Lstat(parentCand)
				if perr != nil {
					if errors.Is(perr, os.ErrNotExist) {
						missingIntermediate = true
						break
					}
					return fail(perr)
				}
				if pinfo.Mode()&os.ModeSymlink != 0 {
					evalParent, eerr := filepath.EvalSymlinks(parentCand)
					if eerr != nil || !isWithinCanonicalRootDir(canonRoot, evalParent) {
						return fail(fmt.Errorf("symlink %q escapes srcRoot or cannot be resolved", curRel))
					}
					evalParentRel, rerr := filepath.Rel(canonRoot, evalParent)
					if rerr != nil {
						return fail(rerr)
					}
					if isSensitiveTreePath(sb, filepath.ToSlash(evalParentRel)) {
						skipSensitive = true
						break
					}
				}
			}
			if missingIntermediate || skipSensitive {
				continue
			}

			cand := filepath.Clean(filepath.Join(canonRoot, filepath.FromSlash(relSlash)))
			if !isWithinCanonicalRootDir(canonRoot, cand) {
				return fail(fmt.Errorf("path %q escapes srcRoot", raw))
			}
			linfo, lerr := os.Lstat(cand)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					continue
				}
				return fail(lerr)
			}

			if linfo.Mode()&os.ModeSymlink != 0 {
				evalTarget, eerr := filepath.EvalSymlinks(cand)
				if eerr != nil || !isWithinCanonicalRootDir(canonRoot, evalTarget) {
					return fail(fmt.Errorf("symlink %q escapes srcRoot or cannot be resolved", relSlash))
				}
				evalRel, rerr := filepath.Rel(canonRoot, evalTarget)
				if rerr != nil {
					return fail(rerr)
				}
				evalRelSlash := filepath.ToSlash(evalRel)
				if isSensitiveTreePath(sb, evalRelSlash) {
					continue
				}
				tinfo, serr := os.Stat(evalTarget)
				if serr != nil {
					return fail(serr)
				}
				if tinfo.IsDir() {
					return fail(fmt.Errorf("symlinked directory %q is not allowed in explicit filesToCopy", relSlash))
				}
				if !tinfo.Mode().IsRegular() {
					continue
				}
				if err := copyRegularFile(relSlash, evalTarget, tinfo.Mode()); err != nil {
					return fail(err)
				}
				continue
			}

			evalCand, eerr := filepath.EvalSymlinks(cand)
			if eerr != nil || !isWithinCanonicalRootDir(canonRoot, evalCand) {
				return fail(fmt.Errorf("path %q escapes srcRoot or cannot be resolved", relSlash))
			}
			evalRel, rerr := filepath.Rel(canonRoot, evalCand)
			if rerr != nil {
				return fail(rerr)
			}
			if isSensitiveTreePath(sb, filepath.ToSlash(evalRel)) {
				continue
			}

			if linfo.IsDir() {
				if err := walkSubtree(evalCand, true); err != nil {
					return fail(err)
				}
				continue
			}
			if !linfo.Mode().IsRegular() {
				continue
			}
			if err := copyRegularFile(relSlash, evalCand, linfo.Mode()); err != nil {
				return fail(err)
			}
		}
	}

	if expectedHashes != nil {
		normalizedExpected := make(map[string]string, len(expectedHashes))
		expKeys := make([]string, 0, len(expectedHashes))
		for k := range expectedHashes {
			expKeys = append(expKeys, k)
		}
		sort.Strings(expKeys)
		for _, rawKey := range expKeys {
			normKey, nerr := normalizeSnapshotRelPath(rawKey)
			if nerr != nil {
				return fail(fmt.Errorf("%w: invalid expected hash path %q: %v", ErrSnapshotMaterializationMismatch, rawKey, nerr))
			}
			wantHash := strings.ToLower(strings.TrimSpace(expectedHashes[rawKey]))
			if prev, dup := normalizedExpected[normKey]; dup && prev != wantHash {
				return fail(fmt.Errorf("%w: duplicate expected hash path %q", ErrSnapshotMaterializationMismatch, normKey))
			}
			normalizedExpected[normKey] = wantHash
			gotHash, exists := fileHashes[normKey]
			if !exists || wantHash == "" || gotHash != wantHash {
				return fail(fmt.Errorf("%w: file %q mismatch (got=%q, want=%q)", ErrSnapshotMaterializationMismatch, normKey, gotHash, wantHash))
			}
		}
		if len(filesToCopy) == 0 {
			matKeys := make([]string, 0, len(fileHashes))
			for p := range fileHashes {
				matKeys = append(matKeys, p)
			}
			sort.Strings(matKeys)
			for _, p := range matKeys {
				if _, ok := normalizedExpected[p]; !ok {
					return fail(fmt.Errorf("%w: materialized file %q absent from expected manifest", ErrSnapshotMaterializationMismatch, p))
				}
			}
		}
	}

	paths := make([]string, 0, len(fileHashes))
	for p := range fileHashes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	comp := sha256.New()
	for _, p := range paths {
		_, _ = comp.Write([]byte(p))
		_, _ = comp.Write([]byte(":"))
		_, _ = comp.Write([]byte(fileHashes[p]))
		_, _ = comp.Write([]byte("\n"))
	}

	return &MaterializedSnapshot{
		Dir:         tmpDir,
		SnapshotSHA: hex.EncodeToString(comp.Sum(nil)),
		FileHashes:  fileHashes,
		Cleanup:     cleanup,
	}, nil
}

func lookupFileHash(hashes map[string]string, filePath string) (string, bool) {
	if len(hashes) == 0 {
		return "", false
	}
	if v, ok := hashes[filePath]; ok {
		return v, true
	}
	norm, err := normalizeSnapshotRelPath(filePath)
	if err != nil {
		return "", false
	}
	if v, ok := hashes[norm]; ok {
		return v, true
	}
	for k, v := range hashes {
		if kn, kerr := normalizeSnapshotRelPath(k); kerr == nil && kn == norm {
			return v, true
		}
	}
	return "", false
}

// CheckTaskSnapshotDrift detects whether a VERIFIED ImprovementTask has drifted
// relative to live workspace file hashes or the live workspace snapshot SHA (F-010).
func CheckTaskSnapshotDrift(task types.ImprovementTask, liveSnapshotSHA string, liveFileHashes map[string]string) (drifted bool, reason string) {
	if task.Status != types.TaskVerified {
		return false, ""
	}
	if len(task.AffectedFiles) > 0 && len(task.ImplementedFileHashes) > 0 {
		for _, f := range task.AffectedFiles {
			expectedHash, hasExpected := lookupFileHash(task.ImplementedFileHashes, f)
			liveHash, hasLive := lookupFileHash(liveFileHashes, f)
			if !hasExpected {
				if hasLive && strings.TrimSpace(liveHash) != "" {
					return true, fmt.Sprintf("affected file %s drifted since verified snapshot", f)
				}
				continue
			}
			if !hasLive || strings.TrimSpace(liveHash) == "" || !strings.EqualFold(strings.TrimSpace(liveHash), strings.TrimSpace(expectedHash)) {
				return true, fmt.Sprintf("affected file %s drifted since verified snapshot", f)
			}
		}
		return false, ""
	}
	if strings.TrimSpace(task.ImplementedSnapshotSHA) != "" &&
		strings.TrimSpace(liveSnapshotSHA) != "" &&
		strings.TrimSpace(task.ImplementedSnapshotSHA) != strings.TrimSpace(liveSnapshotSHA) {
		return true, "workspace snapshot diverged from verified snapshot"
	}
	return false, ""
}
