package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	maxStrictRepoConfigBytes      = 1 << 20 // 1 MiB
	maxStrictSymlinkHops          = 40
	maxYAMLPolicyValidationVisits = 10000
	errWorkspaceStoreOverlapMsg   = "sessions/knowledge directory cannot reside inside target workspace for read-only project intelligence"
)

// ResolvedWorkspacePolicy holds the fail-closed effective policy resolved for a canonical workspace.
type ResolvedWorkspacePolicy struct {
	CanonicalWorkspace    string
	WorkspaceHash         string
	DenyGlobs             []string
	EgressPolicy          EgressPolicy
	TrustedVerifyCommands map[string]types.VerifyCommand
	RepoConfigPresent     bool
}

// WorkspaceIdentity resolves workspacePath to its canonical normalized path and deterministic
// SHA-256 identity hash. It fails closed if workspacePath is empty, missing, a broken symlink,
// or not a directory. On Windows the hash key is case-folded to match hook/auth.go identity semantics.
func WorkspaceIdentity(workspacePath string) (canonicalPath string, workspaceHash string, err error) {
	evalPath, err := resolveExistingWorkspaceDir(workspacePath)
	if err != nil {
		return "", "", err
	}
	normPath := formatCanonicalWorkspacePath(evalPath)
	hashKey := normPath
	if runtime.GOOS == "windows" {
		hashKey = strings.ToLower(hashKey)
	}
	return normPath, types.SHA256Hex([]byte(hashKey)), nil
}

// ValidateNoWorkspaceStoreOverlap enforces fail-closed read-only separation between the target
// workspace and the sessions/knowledge persistence store (F-010). It rejects any configuration
// where sessionsDir, filepath.Join(sessionsDir, "knowledge"), or any nonexistent intermediate
// directory that os.MkdirAll would create equals or resides inside the canonical workspace root.
func ValidateNoWorkspaceStoreOverlap(workspaceRoot, sessionsDir string) error {
	canonWorkspace, err := resolveExistingWorkspaceDir(workspaceRoot)
	if err != nil {
		return err
	}
	if strings.TrimSpace(sessionsDir) == "" {
		return errors.New("sessions directory is empty")
	}

	// Guard against raw ".." segments that could cause os.MkdirAll to create nonexistent
	// intermediate directories inside canonWorkspace or traverse symlinks into canonWorkspace.
	if err := checkRawPathWorkspaceOverlap(canonWorkspace, sessionsDir); err != nil {
		return err
	}

	canonSessions, anchorSessions, err := resolveCanonicalPathWithAnchor(sessionsDir, 0)
	if err != nil {
		return fmt.Errorf("resolve sessions directory %q: %w", sessionsDir, err)
	}
	if err := checkCandidateAndNonExistentParents(canonWorkspace, canonSessions, anchorSessions); err != nil {
		return err
	}

	rawKnowledgeDir := filepath.Join(filepath.FromSlash(strings.TrimSpace(sessionsDir)), "knowledge")
	canonKnowledge, anchorKnowledge, err := resolveCanonicalPathWithAnchor(rawKnowledgeDir, 0)
	if err != nil {
		return fmt.Errorf("resolve knowledge directory %q: %w", rawKnowledgeDir, err)
	}
	if err := checkCandidateAndNonExistentParents(canonWorkspace, canonKnowledge, anchorKnowledge); err != nil {
		return err
	}

	return nil
}

// LoadWorkspaceRepoPolicyStrict reads <workspaceRoot>/.crossverify.yaml fail-closed (F-009).
// Only a genuine os.ErrNotExist from os.Lstat returns (nil, false, nil). Symlinks (including
// dangling symlinks), non-regular files, oversized files (> 1 MiB), TOCTOU swaps, and malformed
// YAML all fail closed with an explicit error.
func LoadWorkspaceRepoPolicyStrict(workspaceRoot string) (repoCfg *RepoConfig, present bool, err error) {
	evalRoot, err := resolveExistingWorkspaceDir(workspaceRoot)
	if err != nil {
		return nil, false, err
	}

	repoCfgPath := filepath.Join(evalRoot, ".crossverify.yaml")
	lstatInfo, err := os.Lstat(repoCfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat repo config .crossverify.yaml: %w", err)
	}

	if lstatInfo.Mode()&os.ModeSymlink != 0 {
		return nil, true, errors.New("repo config .crossverify.yaml must not be a symlink")
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml must be a regular file (mode=%s)", lstatInfo.Mode())
	}
	if lstatInfo.Size() > maxStrictRepoConfigBytes {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml exceeds maximum size of %d bytes (%d bytes)", maxStrictRepoConfigBytes, lstatInfo.Size())
	}

	resolvedPath, _, missing, err := pathutil.ResolveWorkspacePath(".crossverify.yaml", evalRoot, false)
	if err != nil {
		return nil, true, fmt.Errorf("verify repo config .crossverify.yaml containment: %w", err)
	}
	if missing {
		return nil, true, errors.New("repo config .crossverify.yaml disappeared during containment check")
	}

	f, err := os.Open(resolvedPath)
	if err != nil {
		return nil, true, fmt.Errorf("open repo config .crossverify.yaml: %w", err)
	}
	defer f.Close()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, true, fmt.Errorf("stat open repo config .crossverify.yaml: %w", err)
	}
	if !os.SameFile(lstatInfo, fdInfo) {
		return nil, true, errors.New("repo config .crossverify.yaml changed between lstat and open")
	}
	if !fdInfo.Mode().IsRegular() {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml must be a regular file (mode=%s)", fdInfo.Mode())
	}
	if fdInfo.Size() > maxStrictRepoConfigBytes {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml exceeds maximum size of %d bytes (%d bytes)", maxStrictRepoConfigBytes, fdInfo.Size())
	}

	data, err := io.ReadAll(io.LimitReader(f, maxStrictRepoConfigBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read repo config .crossverify.yaml: %w", err)
	}
	if int64(len(data)) > maxStrictRepoConfigBytes {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml exceeds maximum size of %d bytes", maxStrictRepoConfigBytes)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return &RepoConfig{}, true, nil
		}
		return nil, true, fmt.Errorf("parse repo config .crossverify.yaml: %w", err)
	}
	var extra yaml.Node
	if err2 := dec.Decode(&extra); !errors.Is(err2, io.EOF) {
		if err2 != nil {
			return nil, true, fmt.Errorf("parse repo config .crossverify.yaml: trailing YAML content: %w", err2)
		}
		return nil, true, errors.New("parse repo config .crossverify.yaml: multiple YAML documents are not allowed")
	}
	if err := validateRepoPolicyYAMLNodes(&doc); err != nil {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml: %w", err)
	}
	var rc RepoConfig
	if doc.Kind != 0 {
		if err := doc.Decode(&rc); err != nil {
			return nil, true, fmt.Errorf("parse repo config .crossverify.yaml: %w", err)
		}
	}
	if err := validateDenyGlobs(rc.DenyGlobs); err != nil {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml: %w", err)
	}
	if err := validateRepoVerifyCommands(rc.VerifyCommands); err != nil {
		return nil, true, fmt.Errorf("repo config .crossverify.yaml: %w", err)
	}
	return &rc, true, nil
}

// ResolveWorkspacePolicyStrict resolves the complete fail-closed workspace policy by:
//  1. Computing canonical WorkspaceIdentity;
//  2. Scanning all cfg.Projects entries in deterministic sorted order and failing closed if
//     duplicate aliases for the same canonical workspace carry conflicting policy (F-014);
//  3. Loading repo-local .crossverify.yaml strictly via LoadWorkspaceRepoPolicyStrict (F-009);
//  4. Merging operator and repo deny_globs additively while keeping operator egress_policy
//     and verify_commands trust boundaries intact.
func ResolveWorkspacePolicyStrict(cfg *Config, workspaceRoot string) (*ResolvedWorkspacePolicy, error) {
	canonWS, wsHash, err := WorkspaceIdentity(workspaceRoot)
	if err != nil {
		return nil, err
	}

	type matchedProject struct {
		rawKey string
		cfg    ProjectConfig
	}
	var matches []matchedProject
	if cfg != nil && len(cfg.Projects) > 0 {
		keys := make([]string, 0, len(cfg.Projects))
		for k := range cfg.Projects {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			nk, ok := normalizeProjectConfigKey(k)
			if !ok {
				continue
			}
			if equalCanonicalWorkspacePaths(nk, canonWS) {
				matches = append(matches, matchedProject{
					rawKey: k,
					cfg:    cfg.Projects[k],
				})
			}
		}
	}

	var baseProj ProjectConfig
	hasProj := len(matches) > 0
	if hasProj {
		for _, m := range matches {
			if err := validateDenyGlobs(m.cfg.DenyGlobs); err != nil {
				return nil, fmt.Errorf("project %q in config.yaml: %w", m.rawKey, err)
			}
			if _, err := normalizeEgressPolicy(m.cfg.EgressPolicy); err != nil {
				return nil, fmt.Errorf("project %q in config.yaml: %w", m.rawKey, err)
			}
		}
		baseProj = matches[0].cfg
		for i := 1; i < len(matches); i++ {
			conflict, cerr := diffProjectConfigPolicy(baseProj, matches[i].cfg)
			if cerr != nil {
				return nil, fmt.Errorf("project %q in config.yaml: %w", matches[i].rawKey, cerr)
			}
			if conflict != "" {
				return nil, fmt.Errorf(
					"conflicting project entries in config.yaml map to the same canonical workspace %q (%q vs %q): %s",
					canonWS, matches[0].rawKey, matches[i].rawKey, conflict,
				)
			}
		}
	}

	repoCfg, repoPresent, err := LoadWorkspaceRepoPolicyStrict(filepath.FromSlash(canonWS))
	if err != nil {
		return nil, err
	}

	var combinedGlobs []string
	if hasProj {
		combinedGlobs = append(combinedGlobs, baseProj.DenyGlobs...)
	}
	if repoPresent && repoCfg != nil {
		combinedGlobs = append(combinedGlobs, repoCfg.DenyGlobs...)
	}
	effectiveDenyGlobs, err := normalizeDenyGlobs(combinedGlobs)
	if err != nil {
		return nil, err
	}

	var effectiveEgress EgressPolicy
	if hasProj {
		effectiveEgress, err = normalizeEgressPolicy(baseProj.EgressPolicy)
		if err != nil {
			return nil, fmt.Errorf("project %q in config.yaml: %w", matches[0].rawKey, err)
		}
	}

	trustedCmds := map[string]types.VerifyCommand{}
	if hasProj {
		for k, v := range baseProj.VerifyCommands {
			if len(v.Cmd) == 0 {
				continue
			}
			cp := types.VerifyCommand{
				Cmd:            append([]string(nil), v.Cmd...),
				TimeoutSeconds: v.TimeoutSeconds,
				ExecutionSafe:  v.ExecutionSafe,
			}
			if cp.TimeoutSeconds <= 0 {
				cp.TimeoutSeconds = 120
			}
			trustedCmds[k] = cp
		}
	}
	if repoPresent && repoCfg != nil && len(repoCfg.VerifyCommands) > 0 && hasProj && strings.TrimSpace(baseProj.TrustedRepoSHA256) != "" {
		sha, herr := canonicalCommandsHash(repoCfg.VerifyCommands)
		if herr != nil {
			return nil, fmt.Errorf("hash repo verify_commands: %w", herr)
		}
		if strings.EqualFold(strings.TrimSpace(baseProj.TrustedRepoSHA256), sha) {
			for k, v := range repoCfg.VerifyCommands {
				if _, existsGlobal := trustedCmds[k]; existsGlobal || len(v.Cmd) == 0 {
					continue
				}
				cp := types.VerifyCommand{
					Cmd:            append([]string(nil), v.Cmd...),
					TimeoutSeconds: v.TimeoutSeconds,
					ExecutionSafe:  false,
				}
				if cp.TimeoutSeconds <= 0 {
					cp.TimeoutSeconds = 120
				}
				trustedCmds[k] = cp
			}
		}
	}

	return &ResolvedWorkspacePolicy{
		CanonicalWorkspace:    canonWS,
		WorkspaceHash:         wsHash,
		DenyGlobs:             effectiveDenyGlobs,
		EgressPolicy:          effectiveEgress,
		TrustedVerifyCommands: trustedCmds,
		RepoConfigPresent:     repoPresent,
	}, nil
}

func resolveExistingWorkspaceDir(workspacePath string) (string, error) {
	trimmed := strings.TrimSpace(workspacePath)
	if trimmed == "" {
		return "", errors.New("workspace_path is empty")
	}
	abs, err := filepath.Abs(filepath.FromSlash(trimmed))
	if err != nil {
		return "", fmt.Errorf("resolve workspace path %q: %w", workspacePath, err)
	}
	evalPath, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve workspace path %q: %w", workspacePath, err)
	}
	evalPath = canonicalizeExistingDiskSpelling(evalPath)
	fi, err := os.Stat(evalPath)
	if err != nil {
		return "", fmt.Errorf("stat workspace path %q: %w", workspacePath, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("workspace path %q is not a directory", workspacePath)
	}
	return filepath.Clean(evalPath), nil
}

// resolveCanonicalPathAllowNonExistent resolves p to a canonical absolute path even when p
// does not yet exist on disk. It walks upward to the deepest existing ancestor (following any
// live or dangling symlinks along the way), resolves symlinks on that ancestor, and re-joins
// the remaining relative segments cleanly.
func resolveCanonicalPathAllowNonExistent(p string) (string, error) {
	canon, _, err := resolveCanonicalPathWithAnchor(p, 0)
	return canon, err
}

func resolveCanonicalPathWithAnchor(p string, depth int) (canonicalPath string, existingAnchor string, err error) {
	if depth > maxStrictSymlinkHops {
		return "", "", fmt.Errorf("too many symlink hops while resolving %q", p)
	}
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", "", errors.New("path is empty")
	}
	abs, err := filepath.Abs(filepath.FromSlash(trimmed))
	if err != nil {
		return "", "", fmt.Errorf("resolve absolute path %q: %w", p, err)
	}
	abs = filepath.Clean(abs)

	if resolved, eerr := filepath.EvalSymlinks(abs); eerr == nil {
		cleanResolved := canonicalizeExistingDiskSpelling(filepath.Clean(resolved))
		return cleanResolved, cleanResolved, nil
	} else if !isNotExistErr(eerr) {
		return "", "", fmt.Errorf("resolve symlinks for %q: %w", p, eerr)
	}

	cur := abs
	var tail []string
	for {
		fi, lerr := os.Lstat(cur)
		if lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				target, rerr := os.Readlink(cur)
				if rerr != nil {
					return "", "", fmt.Errorf("read symlink %q: %w", cur, rerr)
				}
				return followSymlinkTarget(cur, target, tail, depth)
			}
			if runtime.GOOS == "windows" && fi.Mode()&os.ModeIrregular != 0 {
				if target, rerr := os.Readlink(cur); rerr == nil {
					return followSymlinkTarget(cur, target, tail, depth)
				}
			}
			resolvedAnc, eerr := filepath.EvalSymlinks(cur)
			if eerr != nil {
				return "", "", fmt.Errorf("resolve ancestor %q: %w", cur, eerr)
			}
			resolvedAnc = canonicalizeExistingDiskSpelling(filepath.Clean(resolvedAnc))
			if len(tail) == 0 {
				return resolvedAnc, resolvedAnc, nil
			}
			joined := filepath.Clean(filepath.Join(append([]string{resolvedAnc}, tail...)...))
			return joined, resolvedAnc, nil
		}
		if !isNotExistErr(lerr) {
			return "", "", fmt.Errorf("stat %q: %w", cur, lerr)
		}
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return "", "", fmt.Errorf("no existing ancestor found for path %q", p)
		}
		tail = append([]string{base}, tail...)
		cur = parent
	}
}

func followSymlinkTarget(linkPath, target string, tail []string, depth int) (string, string, error) {
	if !filepath.IsAbs(target) {
		dirAnc, derr := filepath.EvalSymlinks(filepath.Dir(linkPath))
		if derr != nil {
			return "", "", fmt.Errorf("resolve symlink parent %q: %w", linkPath, derr)
		}
		target = filepath.Join(canonicalizeExistingDiskSpelling(filepath.Clean(dirAnc)), target)
	}
	nextPath := target
	if len(tail) > 0 {
		nextPath = filepath.Join(append([]string{target}, tail...)...)
	}
	return resolveCanonicalPathWithAnchor(nextPath, depth+1)
}

func isNotExistErr(err error) bool {
	return err != nil && (errors.Is(err, os.ErrNotExist) || os.IsNotExist(err))
}

func checkRawPathWorkspaceOverlap(canonWorkspace, rawPath string) error {
	rawNative := filepath.FromSlash(strings.TrimSpace(rawPath))
	if !strings.Contains(rawNative, "..") {
		return nil
	}
	if !filepath.IsAbs(rawNative) {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("resolve working directory: %w", err)
		}
		rawNative = wd + string(os.PathSeparator) + rawNative
	}
	vol := filepath.VolumeName(rawNative)
	rest := rawNative[len(vol):]
	if !strings.HasPrefix(rest, string(os.PathSeparator)) {
		return nil
	}
	cur := vol + string(os.PathSeparator)
	rest = strings.TrimLeft(rest, string(os.PathSeparator))

	for _, seg := range strings.Split(rest, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			resolvedCur, _, rerr := resolveCanonicalPathWithAnchor(cur, 0)
			if rerr != nil {
				return fmt.Errorf("resolve sessions directory %q: %w", rawPath, rerr)
			}
			cur = filepath.Dir(resolvedCur)
			continue
		}
		cur = filepath.Join(cur, seg)
		if _, lerr := os.Lstat(cur); isNotExistErr(lerr) {
			canonCur, _, rerr := resolveCanonicalPathWithAnchor(cur, 0)
			if rerr != nil {
				return fmt.Errorf("resolve sessions directory %q: %w", rawPath, rerr)
			}
			if isWithinCanonicalWorkspace(canonWorkspace, canonCur) {
				return fmt.Errorf("%s: %q overlaps workspace %q", errWorkspaceStoreOverlapMsg, canonCur, canonWorkspace)
			}
		} else if lerr != nil {
			return fmt.Errorf("stat sessions directory %q: %w", cur, lerr)
		}
	}

	canonFinal, _, rerr := resolveCanonicalPathWithAnchor(cur, 0)
	if rerr != nil {
		return fmt.Errorf("resolve sessions directory %q: %w", rawPath, rerr)
	}
	if isWithinCanonicalWorkspace(canonWorkspace, canonFinal) || isWithinCanonicalWorkspace(canonFinal, canonWorkspace) {
		return fmt.Errorf("%s: %q overlaps workspace %q", errWorkspaceStoreOverlapMsg, canonFinal, canonWorkspace)
	}
	canonFinalKnowledge, _, kerr := resolveCanonicalPathWithAnchor(filepath.Join(canonFinal, "knowledge"), 0)
	if kerr != nil {
		return fmt.Errorf("resolve knowledge directory for %q: %w", rawPath, kerr)
	}
	if isWithinCanonicalWorkspace(canonWorkspace, canonFinalKnowledge) || isWithinCanonicalWorkspace(canonFinalKnowledge, canonWorkspace) {
		return fmt.Errorf("%s: %q overlaps workspace %q", errWorkspaceStoreOverlapMsg, canonFinalKnowledge, canonWorkspace)
	}
	return nil
}

func checkCandidateAndNonExistentParents(canonWorkspace, candidate, existingAnchor string) error {
	if isWithinCanonicalWorkspace(canonWorkspace, candidate) || isWithinCanonicalWorkspace(candidate, canonWorkspace) {
		return fmt.Errorf("%s: %q overlaps workspace %q", errWorkspaceStoreOverlapMsg, candidate, canonWorkspace)
	}
	cur := filepath.Clean(candidate)
	anchorClean := filepath.Clean(existingAnchor)
	for cur != "" && !sameCanonicalPath(cur, anchorClean) {
		if isWithinCanonicalWorkspace(canonWorkspace, cur) {
			return fmt.Errorf("%s: %q overlaps workspace %q", errWorkspaceStoreOverlapMsg, cur, canonWorkspace)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func isWithinCanonicalWorkspace(canonWorkspace, candidate string) bool {
	if canonWorkspace == "" || candidate == "" {
		return false
	}
	if pathutil.IsWithinCanonicalRoot(canonWorkspace, candidate) {
		return true
	}
	if runtime.GOOS == "windows" {
		if pathutil.IsWithinCanonicalRoot(strings.ToLower(canonWorkspace), strings.ToLower(candidate)) {
			return true
		}
	}
	if fiRoot, err := os.Stat(canonWorkspace); err == nil {
		cur := filepath.Clean(candidate)
		for cur != "" {
			if fiCur, cerr := os.Stat(cur); cerr == nil && os.SameFile(fiRoot, fiCur) {
				return true
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	return false
}

func sameCanonicalPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	if fiA, errA := os.Stat(ca); errA == nil {
		if fiB, errB := os.Stat(cb); errB == nil {
			return os.SameFile(fiA, fiB)
		}
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return false
}

func equalCanonicalWorkspacePaths(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	pa := filepath.FromSlash(a)
	pb := filepath.FromSlash(b)
	fiA, errA := os.Stat(pa)
	fiB, errB := os.Stat(pb)
	if errA == nil && errB == nil {
		return os.SameFile(fiA, fiB)
	}
	if runtime.GOOS == "windows" && errA != nil && errB != nil {
		return strings.EqualFold(a, b)
	}
	return false
}

// canonicalizeExistingDiskSpelling walks an existing symlink-resolved absolute path from its
// volume/root downward and replaces each segment with its exact on-disk directory entry name
// confirmed by os.SameFile. On case-insensitive volumes (macOS APFS/HFS+, Windows NTFS), this
// recovers a single canonical spelling for case aliases while keeping distinct-inode directories
// strictly separate on case-sensitive filesystems.
func canonicalizeExistingDiskSpelling(resolved string) string {
	clean := filepath.Clean(resolved)
	if clean == "" || clean == "." {
		return clean
	}
	vol := filepath.VolumeName(clean)
	rest := clean[len(vol):]
	sep := string(os.PathSeparator)
	if !strings.HasPrefix(rest, sep) {
		return clean
	}
	cur := vol + sep
	trimmedRest := strings.TrimLeft(rest, sep)
	if trimmedRest == "" {
		return cur
	}
	for _, seg := range strings.Split(trimmedRest, sep) {
		if seg == "" || seg == "." {
			continue
		}
		nextCand := filepath.Join(cur, seg)
		resolvedSeg, ok := canonicalizeDiskSegment(cur, seg, nextCand)
		if !ok {
			cur = nextCand
			continue
		}
		cur = filepath.Join(cur, resolvedSeg)
	}
	return filepath.Clean(cur)
}

func canonicalizeDiskSegment(parentDir, seg, candPath string) (string, bool) {
	candInfo, err := os.Lstat(candPath)
	if err != nil {
		return seg, false
	}
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return seg, false
	}
	for _, entry := range entries {
		if entry.Name() == seg && entrySameFile(parentDir, entry, candInfo) {
			return entry.Name(), true
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == seg || !strings.EqualFold(name, seg) {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || (runtime.GOOS == "windows" && entry.Type()&os.ModeIrregular != 0) {
			continue
		}
		if entrySameFile(parentDir, entry, candInfo) {
			return name, true
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == seg || strings.EqualFold(name, seg) {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || (runtime.GOOS == "windows" && entry.Type()&os.ModeIrregular != 0) {
			continue
		}
		if entrySameFile(parentDir, entry, candInfo) {
			return name, true
		}
	}
	return seg, false
}

func entrySameFile(parentDir string, entry os.DirEntry, candInfo os.FileInfo) bool {
	if info, err := entry.Info(); err == nil && os.SameFile(candInfo, info) {
		return true
	}
	if info, err := os.Lstat(filepath.Join(parentDir, entry.Name())); err == nil && os.SameFile(candInfo, info) {
		return true
	}
	return false
}

func formatCanonicalWorkspacePath(abs string) string {
	cleaned := filepath.Clean(abs)
	slashed := filepath.ToSlash(cleaned)
	if len(slashed) >= 2 && slashed[1] == ':' {
		slashed = strings.ToLower(slashed[:1]) + slashed[1:]
	}
	if slashed != "/" {
		slashed = strings.TrimRight(slashed, "/")
	}
	if len(slashed) == 2 && slashed[1] == ':' {
		slashed += "/"
	}
	return slashed
}

func normalizeProjectConfigKey(rawKey string) (string, bool) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return "", false
	}
	if resolved, err := resolveCanonicalPathAllowNonExistent(trimmed); err == nil {
		return formatCanonicalWorkspacePath(resolved), true
	}
	if nk, err := NormalizeWorkspacePath(trimmed); err == nil {
		return nk, true
	}
	return "", false
}

func validateDenyGlobs(globs []string) error {
	for i, g := range globs {
		if err := sandbox.ValidateDenyGlob(g); err != nil {
			return fmt.Errorf("deny_globs[%d]: %w", i, err)
		}
	}
	return nil
}

func validateRepoVerifyCommands(cmds map[string]types.VerifyCommand) error {
	if len(cmds) == 0 {
		return nil
	}
	keys := make([]string, 0, len(cmds))
	for k := range cmds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if cmds[k].ExecutionSafe {
			return fmt.Errorf("verify_commands[%q]: repo .crossverify.yaml cannot set execution_safe=true; configure execution_safe in operator global config.yaml", k)
		}
	}
	return nil
}

// validateRepoPolicyYAMLNodes pre-validates YAML sequence nodes in repository-local
// .crossverify.yaml before yaml.v3 decodes into Go slices (which would otherwise silently
// drop null/bare-dash sequence items).
func validateRepoPolicyYAMLNodes(doc *yaml.Node) error {
	root, err := unwrapYAMLDocumentRoot(doc)
	if err != nil {
		return err
	}
	if root == nil {
		return nil
	}
	active := map[*yaml.Node]bool{}
	visits := 0
	return walkYAMLMappingEntries(".crossverify.yaml", root, active, &visits, func(keyNode, valNode *yaml.Node) error {
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode || isYAMLNullNode(keyNode) {
			return nil
		}
		if keyNode.Value == "deny_globs" {
			return validateYAMLPolicyStringSeq("deny_globs", valNode)
		}
		return nil
	})
}

// validateOperatorPolicyYAMLNodes pre-validates YAML sequence nodes in operator config.yaml
// (projects.<path>.deny_globs, projects.<path>.egress_policy.allowed_providers, and
// projects.<path>.egress_policy.allowed_hosts) before yaml.v3 decodes into Go slices.
func validateOperatorPolicyYAMLNodes(doc *yaml.Node) error {
	root, err := unwrapYAMLDocumentRoot(doc)
	if err != nil {
		return err
	}
	if root == nil {
		return nil
	}
	active := map[*yaml.Node]bool{}
	visits := 0
	return walkYAMLMappingEntries("config.yaml", root, active, &visits, func(keyNode, valNode *yaml.Node) error {
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode || isYAMLNullNode(keyNode) {
			return nil
		}
		if keyNode.Value == "projects" {
			return validateProjectsMappingYAMLNode("projects", valNode, active, &visits)
		}
		return nil
	})
}

func validateProjectsMappingYAMLNode(section string, node *yaml.Node, active map[*yaml.Node]bool, visits *int) error {
	return walkYAMLMappingEntries(section, node, active, visits, func(keyNode, valNode *yaml.Node) error {
		projLabel := "<non-scalar>"
		if keyNode != nil && keyNode.Kind == yaml.ScalarNode {
			projLabel = fmt.Sprintf("%q", keyNode.Value)
		}
		return validateProjectEntryYAMLNode(fmt.Sprintf("%s[%s]", section, projLabel), valNode, active, visits)
	})
}

func validateProjectEntryYAMLNode(section string, node *yaml.Node, active map[*yaml.Node]bool, visits *int) error {
	return walkYAMLMappingEntries(section, node, active, visits, func(keyNode, valNode *yaml.Node) error {
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode || isYAMLNullNode(keyNode) {
			return nil
		}
		switch keyNode.Value {
		case "deny_globs":
			return validateYAMLPolicyStringSeq(section+".deny_globs", valNode)
		case "egress_policy":
			return validateEgressPolicyYAMLNode(section+".egress_policy", valNode, active, visits)
		default:
			return nil
		}
	})
}

func validateEgressPolicyYAMLNode(section string, node *yaml.Node, active map[*yaml.Node]bool, visits *int) error {
	return walkYAMLMappingEntries(section, node, active, visits, func(keyNode, valNode *yaml.Node) error {
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode || isYAMLNullNode(keyNode) {
			return nil
		}
		switch keyNode.Value {
		case "allowed_providers":
			return validateYAMLPolicyStringSeq(section+".allowed_providers", valNode)
		case "allowed_hosts":
			return validateYAMLPolicyStringSeq(section+".allowed_hosts", valNode)
		default:
			return nil
		}
	})
}

func isYAMLNullNode(n *yaml.Node) bool {
	return n == nil || (n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || n.ShortTag() == "!!null"))
}

func unwrapYAMLDocumentRoot(doc *yaml.Node) (*yaml.Node, error) {
	if doc == nil || doc.Kind == 0 {
		return nil, nil
	}
	root := doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil, nil
		}
		root = root.Content[0]
	}
	root, err := dereferenceYAMLAlias(root)
	if err != nil {
		return nil, err
	}
	if isYAMLNullNode(root) {
		return nil, nil
	}
	return root, nil
}

// walkYAMLMappingEntries visits every key/value entry in a YAML mapping node, following
// aliases and !!merge (<<) references while guarding against cycles and exponential DAG bombs.
func walkYAMLMappingEntries(
	section string,
	node *yaml.Node,
	active map[*yaml.Node]bool,
	visits *int,
	visit func(keyNode, valNode *yaml.Node) error,
) error {
	var err error
	node, err = dereferenceYAMLAlias(node)
	if err != nil {
		return fmt.Errorf("%s: %w", section, err)
	}
	if isYAMLNullNode(node) {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	if node.Tag == "!!null" || node.ShortTag() == "!!null" {
		return fmt.Errorf("%s: mapping must not be tagged !!null", section)
	}
	if active[node] {
		return fmt.Errorf("%s: cyclic YAML alias", section)
	}
	*visits++
	if *visits > maxYAMLPolicyValidationVisits {
		return fmt.Errorf("%s: YAML alias/merge expansion limit exceeded", section)
	}
	if len(node.Content)%2 != 0 {
		return fmt.Errorf("%s: malformed YAML mapping", section)
	}
	active[node] = true
	defer delete(active, node)

	for i := 0; i < len(node.Content); i += 2 {
		keyNode, kerr := dereferenceYAMLAlias(node.Content[i])
		if kerr != nil {
			return fmt.Errorf("%s: %w", section, kerr)
		}
		valNode := node.Content[i+1]
		if keyNode != nil && keyNode.Kind == yaml.ScalarNode && (keyNode.Tag == "!!merge" || keyNode.ShortTag() == "!!merge") {
			if merr := walkYAMLMergedMappings(section, valNode, active, visits, visit); merr != nil {
				return merr
			}
			continue
		}
		if err := visit(keyNode, valNode); err != nil {
			return err
		}
	}
	return nil
}

func walkYAMLMergedMappings(
	section string,
	node *yaml.Node,
	active map[*yaml.Node]bool,
	visits *int,
	visit func(keyNode, valNode *yaml.Node) error,
) error {
	var err error
	node, err = dereferenceYAMLAlias(node)
	if err != nil {
		return fmt.Errorf("%s: %w", section, err)
	}
	if node == nil {
		return fmt.Errorf("%s: invalid YAML merge value", section)
	}
	switch node.Kind {
	case yaml.MappingNode:
		return walkYAMLMappingEntries(section, node, active, visits, visit)
	case yaml.SequenceNode:
		if active[node] {
			return fmt.Errorf("%s: cyclic YAML alias", section)
		}
		*visits++
		if *visits > maxYAMLPolicyValidationVisits {
			return fmt.Errorf("%s: YAML alias/merge expansion limit exceeded", section)
		}
		active[node] = true
		defer delete(active, node)
		for _, elem := range node.Content {
			elem, err = dereferenceYAMLAlias(elem)
			if err != nil {
				return fmt.Errorf("%s: %w", section, err)
			}
			if elem == nil || elem.Kind != yaml.MappingNode {
				return fmt.Errorf("%s: YAML merge sequence entries must be mappings", section)
			}
			if err := walkYAMLMappingEntries(section, elem, active, visits, visit); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("%s: YAML merge key must reference a mapping or sequence of mappings", section)
	}
}

// validateYAMLPolicyStringSeq enforces fail-closed validation on a YAML sequence node
// representing a security policy string list (deny_globs, allowed_providers, allowed_hosts).
// Every element must be a non-null, non-empty scalar string (after resolving YAML aliases).
func validateYAMLPolicyStringSeq(fieldPath string, node *yaml.Node) error {
	var err error
	node, err = dereferenceYAMLAlias(node)
	if err != nil {
		return fmt.Errorf("%s: %w", fieldPath, err)
	}
	if isYAMLNullNode(node) {
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: expected a YAML sequence of non-empty strings", fieldPath)
	}
	if node.Tag == "!!null" || node.ShortTag() == "!!null" {
		return fmt.Errorf("%s: sequence must not be tagged !!null", fieldPath)
	}
	for i, rawElem := range node.Content {
		elem, err := dereferenceYAMLAlias(rawElem)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", fieldPath, i, err)
		}
		if elem == nil {
			return fmt.Errorf("%s[%d]: entry must not be null", fieldPath, i)
		}
		if elem.Kind != yaml.ScalarNode {
			return fmt.Errorf("%s[%d]: expected string scalar, got %s", fieldPath, i, yamlNodeKindName(elem.Kind))
		}
		if elem.Tag == "!!null" || elem.ShortTag() == "!!null" {
			return fmt.Errorf("%s[%d]: entry must not be null (YAML null or bare '-' list item is not allowed)", fieldPath, i)
		}
		if strings.TrimSpace(elem.Value) == "" {
			return fmt.Errorf("%s[%d]: entry must not be empty or whitespace", fieldPath, i)
		}
	}
	return nil
}

func yamlNodeKindName(kind yaml.Kind) string {
	switch kind {
	case yaml.MappingNode:
		return "YAML mapping"
	case yaml.SequenceNode:
		return "YAML sequence"
	case yaml.ScalarNode:
		return "YAML scalar"
	case yaml.DocumentNode:
		return "YAML document"
	case yaml.AliasNode:
		return "YAML alias"
	default:
		return fmt.Sprintf("YAML node kind %d", kind)
	}
}

func normalizeDenyGlobs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for i, g := range in {
		if err := sandbox.ValidateDenyGlob(g); err != nil {
			return nil, fmt.Errorf("deny_globs[%d]: %w", i, err)
		}
		v := strings.TrimSpace(g)
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeCaseInsensitiveList(field string, in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for i, item := range in {
		v := strings.ToLower(strings.TrimSpace(item))
		if v == "" {
			return nil, fmt.Errorf("%s[%d]: entry must not be empty or whitespace", field, i)
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeEgressPolicy(ep *EgressPolicy) (EgressPolicy, error) {
	if ep == nil {
		return EgressPolicy{}, nil
	}
	providers, err := normalizeCaseInsensitiveList("egress_policy.allowed_providers", ep.AllowedProviders)
	if err != nil {
		return EgressPolicy{}, err
	}
	hosts, err := normalizeCaseInsensitiveList("egress_policy.allowed_hosts", ep.AllowedHosts)
	if err != nil {
		return EgressPolicy{}, err
	}
	return EgressPolicy{
		LocalOnly:        ep.LocalOnly,
		AllowedProviders: providers,
		AllowedHosts:     hosts,
	}, nil
}

func normalizeVerifyCommandsForCompare(in map[string]types.VerifyCommand) map[string]types.VerifyCommand {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]types.VerifyCommand, len(in))
	for k, v := range in {
		cp := types.VerifyCommand{
			Cmd:            append([]string(nil), v.Cmd...),
			TimeoutSeconds: v.TimeoutSeconds,
			ExecutionSafe:  v.ExecutionSafe,
		}
		if len(cp.Cmd) > 0 && cp.TimeoutSeconds <= 0 {
			cp.TimeoutSeconds = 120
		}
		out[k] = cp
	}
	return out
}

func diffProjectConfigPolicy(a, b ProjectConfig) (string, error) {
	globsA, err := normalizeDenyGlobs(a.DenyGlobs)
	if err != nil {
		return "", err
	}
	globsB, err := normalizeDenyGlobs(b.DenyGlobs)
	if err != nil {
		return "", err
	}
	if !slices.Equal(globsA, globsB) {
		return fmt.Sprintf("deny_globs conflict (%v vs %v)", globsA, globsB), nil
	}

	egA, err := normalizeEgressPolicy(a.EgressPolicy)
	if err != nil {
		return "", err
	}
	egB, err := normalizeEgressPolicy(b.EgressPolicy)
	if err != nil {
		return "", err
	}
	if egA.LocalOnly != egB.LocalOnly {
		return fmt.Sprintf("egress_policy.local_only conflict (%v vs %v)", egA.LocalOnly, egB.LocalOnly), nil
	}
	if !slices.Equal(egA.AllowedProviders, egB.AllowedProviders) {
		return fmt.Sprintf("egress_policy.allowed_providers conflict (%v vs %v)", egA.AllowedProviders, egB.AllowedProviders), nil
	}
	if !slices.Equal(egA.AllowedHosts, egB.AllowedHosts) {
		return fmt.Sprintf("egress_policy.allowed_hosts conflict (%v vs %v)", egA.AllowedHosts, egB.AllowedHosts), nil
	}

	cmdsA := normalizeVerifyCommandsForCompare(a.VerifyCommands)
	cmdsB := normalizeVerifyCommandsForCompare(b.VerifyCommands)
	if len(cmdsA) != len(cmdsB) {
		return fmt.Sprintf("verify_commands conflict (%d vs %d commands)", len(cmdsA), len(cmdsB)), nil
	}
	cmdKeys := make([]string, 0, len(cmdsA))
	for k := range cmdsA {
		cmdKeys = append(cmdKeys, k)
	}
	sort.Strings(cmdKeys)
	for _, k := range cmdKeys {
		va := cmdsA[k]
		vb, ok := cmdsB[k]
		if !ok {
			return fmt.Sprintf("verify_commands conflict (missing command %q)", k), nil
		}
		if !slices.Equal(va.Cmd, vb.Cmd) {
			return fmt.Sprintf("verify_commands[%q].cmd conflict (%v vs %v)", k, va.Cmd, vb.Cmd), nil
		}
		if va.TimeoutSeconds != vb.TimeoutSeconds {
			return fmt.Sprintf("verify_commands[%q].timeout_seconds conflict (%d vs %d)", k, va.TimeoutSeconds, vb.TimeoutSeconds), nil
		}
		if va.ExecutionSafe != vb.ExecutionSafe {
			return fmt.Sprintf("verify_commands[%q].execution_safe conflict (%v vs %v)", k, va.ExecutionSafe, vb.ExecutionSafe), nil
		}
	}

	shaA := strings.ToLower(strings.TrimSpace(a.TrustedRepoSHA256))
	shaB := strings.ToLower(strings.TrimSpace(b.TrustedRepoSHA256))
	if shaA != shaB {
		return fmt.Sprintf("trusted_sha256 conflict (%q vs %q)", shaA, shaB), nil
	}

	return "", nil
}
