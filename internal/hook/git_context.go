package hook

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
)

var (
	repoKeyResolverHook func(segDir string, gitCSteps []string, rawGitDir, rawWorkTree string) (repoKey string, repoOK bool, mutKey string, mutOK bool)
	gitExecGuardHook    func(op string)
)

func guardGitExec(op string) {
	if gitExecGuardHook != nil {
		gitExecGuardHook(op)
	}
}

func encodeRepoKeyPart(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

func resolveRepoKeys(
	segDir string,
	gitCSteps []string,
	rawGitDir, rawWorkTree string,
	cache map[string]string,
) (repoKey string, repoOK bool, mutKey string, mutOK bool) {
	discoveryDir := segDir
	if strings.TrimSpace(discoveryDir) == "" {
		discoveryDir = rawWorkTree
	}
	if strings.TrimSpace(discoveryDir) == "" {
		if wd, err := os.Getwd(); err == nil {
			discoveryDir = wd
		}
	}
	if strings.TrimSpace(discoveryDir) == "" {
		return "", false, "", false
	}
	var cKeyB strings.Builder
	for _, step := range gitCSteps {
		cKeyB.WriteString(encodeRepoKeyPart(step))
	}
	baseKey := encodeRepoKeyPart(discoveryDir) + cKeyB.String() + encodeRepoKeyPart(rawGitDir) + encodeRepoKeyPart(rawWorkTree)
	gdCacheKey := "gitdir\x00" + baseKey
	cdCacheKey := "commondir\x00" + baseKey
	if cache != nil {
		gdCached, gdOK := cache[gdCacheKey]
		cdCached, cdOK := cache[cdCacheKey]
		if gdOK && cdOK {
			return gdCached, true, cdCached, true
		}
	}
	if repoKeyResolverHook != nil {
		repoKey, repoOK, mutKey, mutOK = repoKeyResolverHook(discoveryDir, gitCSteps, rawGitDir, rawWorkTree)
		if cache != nil {
			if repoOK {
				cache[gdCacheKey] = repoKey
			}
			if mutOK {
				cache[cdCacheKey] = mutKey
			}
		}
		return repoKey, repoOK, mutKey, mutOK
	}
	rawGitDirOut, rawCommonDir := resolveGitDirAndCommonDirWithOptions(discoveryDir, sandbox.GitRunOptions{
		CSteps:   gitCSteps,
		GitDir:   rawGitDir,
		WorkTree: rawWorkTree,
	})
	normalizeDir := func(p string) (string, bool) {
		if p == "" {
			return "", false
		}
		norm, err := config.NormalizeWorkspacePath(p)
		if err != nil || norm == "" {
			return "", false
		}
		if runtime.GOOS == "windows" {
			norm = strings.ToLower(norm)
		}
		return norm, true
	}
	repoKey, repoOK = normalizeDir(rawGitDirOut)
	mutKey, mutOK = normalizeDir(rawCommonDir)
	if cache != nil {
		if repoOK {
			cache[gdCacheKey] = repoKey
		}
		if mutOK {
			cache[cdCacheKey] = mutKey
		}
	}
	return repoKey, repoOK, mutKey, mutOK
}

func resolveDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) || isWindowsDriveAbs(step) {
		return step
	}
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(step, `\`) || strings.HasPrefix(step, `/`) {
			if vol := filepath.VolumeName(base); vol != "" {
				return vol + step
			}
			return step
		}
		if vol := filepath.VolumeName(step); vol != "" {
			return step
		}
	}
	if base == "" {
		return step
	}
	vol := ""
	if runtime.GOOS == "windows" {
		vol = filepath.VolumeName(base)
	}
	rest := base[len(vol):]
	trimmedRest := strings.TrimRight(rest, `/\`)
	if trimmedRest == "" {
		if rest != "" {
			return vol + rest[:1] + step
		}
		return vol + step
	}
	return vol + trimmedRest + string(os.PathSeparator) + step
}

func resolveLogicalDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) || isWindowsDriveAbs(step) {
		return filepath.Clean(step)
	}
	if base != "" {
		return filepath.Clean(resolveDirStep(base, step))
	}
	return filepath.Clean(step)
}

func resolvePhysicalDirStep(base, step string) string {
	phys := resolveDirStep(base, step)
	if phys == "" {
		return ""
	}
	if real, err := filepath.EvalSymlinks(phys); err == nil && strings.TrimSpace(real) != "" {
		return real
	}
	return phys
}

// resolveActiveGitIndexPath resolves a raw GIT_INDEX_FILE / GIT_DIR / GIT_WORK_TREE value
// WITHOUT trimming boundary whitespace (preserving valid POSIX paths with leading/trailing spaces) (F-015).
func resolveActiveGitIndexPath(rawEnv, workspaceDir string) string {
	if rawEnv == "" {
		return ""
	}
	if filepath.IsAbs(rawEnv) {
		return rawEnv
	}
	if workspaceDir != "" {
		cand := workspaceDir + string(os.PathSeparator) + rawEnv
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		wdCand := wd + string(os.PathSeparator) + rawEnv
		if _, err := os.Stat(wdCand); err == nil {
			return wdCand
		}
	}
	if workspaceDir != "" {
		return workspaceDir + string(os.PathSeparator) + rawEnv
	}
	return rawEnv
}

func resolveGitRootWithOptions(dir string, opts sandbox.GitRunOptions) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	guardGitExec("resolveGitRootWithOptions")
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--show-toplevel")
	if err != nil || code != 0 {
		return ""
	}
	top := strings.TrimSpace(out)
	if top == "" {
		return ""
	}
	return filepath.FromSlash(top)
}

func resolveGitDirWithOptions(dir string, opts sandbox.GitRunOptions) string {
	gitDir, _ := resolveGitDirAndCommonDirWithOptions(dir, opts)
	return gitDir
}

func resolveGitDirAndCommonDirWithOptions(dir string, opts sandbox.GitRunOptions) (gitDir string, commonDir string) {
	if strings.TrimSpace(dir) == "" {
		return "", ""
	}
	resolveOne := func(p string) string {
		p = filepath.FromSlash(strings.TrimSpace(p))
		if p == "" {
			return ""
		}
		if !filepath.IsAbs(p) {
			return resolveDirStep(dir, p)
		}
		return filepath.Clean(p)
	}
	guardGitExec("resolveGitDirAndCommonDirWithOptions")
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
	if err == nil && code == 0 {
		lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")), "\n")
		if len(lines) >= 2 {
			gd := resolveOne(lines[0])
			cd := resolveOne(lines[1])
			if gd != "" && cd != "" {
				return gd, cd
			}
		}
	}
	out, _, code, err = sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--absolute-git-dir", "--git-common-dir")
	if err != nil || code != 0 {
		return "", ""
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")), "\n")
	if len(lines) < 2 {
		return "", ""
	}
	return resolveOne(lines[0]), resolveOne(lines[1])
}

// currentGitBranchWithOptions returns the positively identified local branch name and known=true.
// On detached HEAD, empty branch, non-branch symbolic ref, non-Git workspace, or Git error, it
// returns ("", false) so callers fail closed instead of treating unknown/detached HEAD as exempt.
func currentGitBranchWithOptions(dir string, opts sandbox.GitRunOptions) (string, bool) {
	if strings.TrimSpace(dir) == "" {
		return "", false
	}
	guardGitExec("currentGitBranchWithOptions")
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "symbolic-ref", "--quiet", "HEAD")
	if err != nil || code != 0 {
		return "", false
	}
	ref := strings.TrimSpace(out)
	if !strings.HasPrefix(ref, "refs/heads/") {
		return "", false
	}
	b := strings.TrimPrefix(ref, "refs/heads/")
	if b == "" {
		return "", false
	}
	return b, true
}

func gitLocalBranchExists(dir string, opts sandbox.GitRunOptions, branch string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(branch) == "" {
		return false
	}
	guardGitExec("gitLocalBranchExists")
	_, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+branch)
	return err == nil && code == 0
}

func resolveGitIndexWithOptions(dir string, opts sandbox.GitRunOptions) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("empty workspace directory")
	}
	guardGitExec("resolveGitIndexWithOptions")
	out, errOut, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--path-format=absolute", "--git-path", "index")
	if err == nil && code == 0 {
		resolved := strings.TrimRight(out, "\r\n")
		if resolved == "" {
			return "", fmt.Errorf("empty --git-path index output")
		}
		return filepath.FromSlash(resolved), nil
	}
	// Fallback for Git < 2.31 without --path-format=absolute.
	if err == nil && strings.Contains(errOut, "path-format") {
		relOut, relErrOut, relCode, relErr := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--git-path", "index")
		if relErr != nil || relCode != 0 {
			return "", fmt.Errorf("git rev-parse --git-path index failed (code=%d err=%v stderr=%s)", relCode, relErr, strings.TrimSpace(relErrOut))
		}
		rel := filepath.FromSlash(strings.TrimRight(relOut, "\r\n"))
		if rel == "" {
			return "", fmt.Errorf("empty --git-path index output")
		}
		if filepath.IsAbs(rel) {
			return rel, nil
		}
		// Resolve relative to the exact post-(-C) working directory when available.
		topOut, _, topCode, topErr := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--show-toplevel")
		if topErr == nil && topCode == 0 {
			prefOut, _, prefCode, prefErr := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--show-prefix")
			if prefErr == nil && prefCode == 0 {
				top := filepath.FromSlash(strings.TrimRight(topOut, "\r\n"))
				pref := filepath.FromSlash(strings.TrimRight(prefOut, "\r\n"))
				baseCwd := top
				if pref != "" {
					baseCwd = filepath.Join(top, pref)
				}
				return baseCwd + string(os.PathSeparator) + rel, nil
			}
		}
		if len(opts.CSteps) == 0 {
			return resolveActiveGitIndexPath(opts.IndexFile, dir), nil
		}
		return "", fmt.Errorf("could not resolve relative index path without --path-format=absolute")
	}
	if err != nil {
		return "", err
	}
	return "", fmt.Errorf("git rev-parse --git-path index exited %d: %s", code, strings.TrimSpace(errOut))
}

func checkDisallowedProcessGitEnv() string {
	for _, k := range []string{
		"GIT_COMMON_DIR",
		"GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES",
	} {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return fmt.Sprintf("CrossVerify gate [%s]: %s environment override is not permitted on gated Git operations; failing closed.", DenialGitTargetError, k)
		}
	}
	return ""
}

func resolveRepoContext(opts GitTargetOptions, actionLabel string) ResolvedGitTarget {
	if !opts.ConfigEnvIgnoreProc {
		if envErr := checkDisallowedProcessGitEnv(); envErr != "" {
			return ResolvedGitTarget{
				ResolutionErr: envErr,
			}
		}
	}
	if opts.ConfigEnvErr != "" {
		return ResolvedGitTarget{
			ResolutionErr: opts.ConfigEnvErr,
		}
	}
	discoveryDir := opts.WorkDir
	if strings.TrimSpace(discoveryDir) == "" {
		discoveryDir = opts.WorkTree
	}
	if strings.TrimSpace(discoveryDir) == "" {
		return ResolvedGitTarget{
			ResolutionErr: fmt.Sprintf("CrossVerify %s gate: workspace directory is empty; failing closed.", actionLabel),
		}
	}

	qctx := configQueryContext{
		BaseDir:     discoveryDir,
		CSteps:      opts.GitCSteps,
		RawGitDir:   opts.GitDir,
		RawWorkTree: opts.WorkTree,
	}
	if cfgErr := checkInvocationConfigContext(qctx, opts, actionLabel); cfgErr != "" {
		return ResolvedGitTarget{
			ResolutionErr: cfgErr,
		}
	}

	discoveryOpts := sandbox.GitRunOptions{
		CSteps:    opts.GitCSteps,
		GitDir:    opts.GitDir,
		WorkTree:  opts.WorkTree,
		IndexFile: opts.IndexFile,
	}

	selectedGitDir := resolveGitDirWithOptions(discoveryDir, discoveryOpts)
	if (opts.GitDir != "" || opts.WorkTree != "" || len(opts.GitCSteps) > 0) && selectedGitDir == "" {
		return ResolvedGitTarget{
			ResolutionErr: fmt.Sprintf("CrossVerify %s gate: could not verify selected Git directory (git-dir=%q, work-tree=%q).", actionLabel, opts.GitDir, opts.WorkTree),
		}
	}
	if selectedGitDir != "" {
		if _, err := config.NormalizeWorkspacePath(selectedGitDir); err != nil {
			return ResolvedGitTarget{
				ResolutionErr: fmt.Sprintf("CrossVerify %s gate: could not normalize selected Git directory %q: %v", actionLabel, selectedGitDir, err),
			}
		}
	}

	top := resolveGitRootWithOptions(discoveryDir, discoveryOpts)
	hasWorkTree := top != ""
	if !hasWorkTree && opts.WorkTree != "" {
		return ResolvedGitTarget{
			ResolutionErr: fmt.Sprintf("CrossVerify %s gate: could not verify selected work-tree %q.", actionLabel, opts.WorkTree),
		}
	}
	repoRoot := top
	if repoRoot == "" {
		if selectedGitDir != "" && (len(opts.GitCSteps) > 0 || opts.GitDir != "") {
			repoRoot = selectedGitDir
		} else {
			repoRoot = discoveryDir
		}
	}
	if _, err := config.NormalizeWorkspacePath(repoRoot); err != nil {
		return ResolvedGitTarget{
			ResolutionErr: fmt.Sprintf("CrossVerify %s gate: could not normalize workspace path %q: %v", actionLabel, repoRoot, err),
		}
	}

	activeIndex := ""
	if opts.IndexFile != "" {
		idxPath, ierr := resolveGitIndexWithOptions(discoveryDir, discoveryOpts)
		if ierr != nil {
			return ResolvedGitTarget{
				ResolutionErr: fmt.Sprintf("CrossVerify %s gate: could not verify selected Git index %q: %v", actionLabel, opts.IndexFile, ierr),
			}
		}
		activeIndex = idxPath
	}

	pinnedGitOpts := sandbox.GitRunOptions{
		IndexFile: activeIndex,
		GitDir:    selectedGitDir,
	}
	if hasWorkTree {
		pinnedGitOpts.WorkTree = repoRoot
	}

	branch, branchKnown := currentGitBranchWithOptions(repoRoot, sandbox.GitRunOptions{
		GitDir:   pinnedGitOpts.GitDir,
		WorkTree: pinnedGitOpts.WorkTree,
	})

	return ResolvedGitTarget{
		RepoRoot:          repoRoot,
		SelectedGitDir:    selectedGitDir,
		GitOpts:           pinnedGitOpts,
		ConfigBaseDir:     discoveryDir,
		ConfigCSteps:      append([]string(nil), opts.GitCSteps...),
		ConfigRawGitDir:   opts.GitDir,
		ConfigRawWorkTree: opts.WorkTree,
		Branch:            branch,
		BranchKnown:       branchKnown,
	}
}
