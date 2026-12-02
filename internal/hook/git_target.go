package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
)

type GitTargetOptions struct {
	WorkDir             string
	GitCSteps           []string
	GitDir              string
	WorkTree            string
	IndexFile           string
	ConfigOverrides     []string
	ConfigEnvOverrides  map[string]string
	ConfigEnvUnset      map[string]bool
	ConfigEnvIgnoreProc bool
	ConfigEnvErr        string
}

type configQueryOptions struct {
	Overrides     []string
	EnvOverrides  map[string]string
	EnvUnset      map[string]bool
	EnvIgnoreProc bool
}

type configQueryContext struct {
	BaseDir     string
	CSteps      []string
	RawGitDir   string
	RawWorkTree string
}

type TargetRefSpec struct {
	Ref       string
	CommitSHA string
}

type ResolvedGitTarget struct {
	RepoRoot          string
	SelectedGitDir    string
	GitOpts           sandbox.GitRunOptions
	ConfigBaseDir     string
	ConfigCSteps      []string
	ConfigRawGitDir   string
	ConfigRawWorkTree string
	Branch            string
	BranchKnown       bool
	TargetRefs        []string
	TargetRefSpecs    []TargetRefSpec
	DeleteOnly        bool
	ResolutionErr     string
}

func (r *ResolvedGitTarget) configQueryContext() configQueryContext {
	baseDir := r.ConfigBaseDir
	if strings.TrimSpace(baseDir) == "" {
		baseDir = r.RepoRoot
	}
	return configQueryContext{
		BaseDir:     baseDir,
		CSteps:      r.ConfigCSteps,
		RawGitDir:   r.ConfigRawGitDir,
		RawWorkTree: r.ConfigRawWorkTree,
	}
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
	_, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+branch)
	return err == nil && code == 0
}

func resolveGitIndexWithOptions(dir string, opts sandbox.GitRunOptions) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("empty workspace directory")
	}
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

func resolveRepoContext(opts GitTargetOptions, actionLabel string) ResolvedGitTarget {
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

// ResolveGitTarget resolves repository paths, branch identity, and target refs for a gated
// Git action, failing closed on path normalization errors, detached/unknown branches, or
// ambiguous push/merge targets.
func ResolveGitTarget(opts GitTargetOptions, action DeliveryAction, pushSpec pushTargetSpec, mergeRefs []string, branchHint string, branchHintCreated, branchHintDetached bool) ResolvedGitTarget {
	actionLabel := string(action)
	if actionLabel == "" {
		actionLabel = "delivery"
	}
	res := resolveRepoContext(opts, actionLabel)
	if res.ResolutionErr != "" {
		return res
	}

	if branchHintDetached {
		res.Branch = ""
		res.BranchKnown = false
	} else if branchHint != "" {
		if branchHintCreated || isProtectedTrunkBranch(branchHint) || gitLocalBranchExists(res.RepoRoot, res.GitOpts, branchHint) {
			res.Branch = branchHint
			res.BranchKnown = true
		} else {
			res.Branch = ""
			res.BranchKnown = false
		}
	}

	switch action {
	case DeliveryCommit:
		return res
	case DeliveryPush:
		if opts.ConfigEnvErr != "" {
			res.ResolutionErr = opts.ConfigEnvErr
			return res
		}
		resolvePushTargets(&res, pushSpec, configQueryOptions{
			Overrides:     opts.ConfigOverrides,
			EnvOverrides:  opts.ConfigEnvOverrides,
			EnvUnset:      opts.ConfigEnvUnset,
			EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
		})
		populateTargetRefSpecs(&res)
		return res
	case DeliveryMerge:
		if opts.ConfigEnvErr != "" {
			res.ResolutionErr = opts.ConfigEnvErr
			return res
		}
		resolveMergeTargetsWithConfig(&res, mergeRefs, configQueryOptions{
			Overrides:     opts.ConfigOverrides,
			EnvOverrides:  opts.ConfigEnvOverrides,
			EnvUnset:      opts.ConfigEnvUnset,
			EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
		})
		populateTargetRefSpecs(&res)
		return res
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify gate: unsupported delivery action %q; failing closed.", action)
		return res
	}
}

func parseFetchHeadFile(selectedGitDir string) ([]string, error) {
	if strings.TrimSpace(selectedGitDir) == "" {
		return nil, fmt.Errorf("missing Git directory for FETCH_HEAD")
	}
	raw, err := os.ReadFile(filepath.Join(selectedGitDir, "FETCH_HEAD"))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var refs []string
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) < 3 || !isValidHexOID(parts[0]) {
			return nil, fmt.Errorf("malformed FETCH_HEAD entry %q", line)
		}
		if parts[1] == "not-for-merge" {
			continue
		}
		if !seen[parts[0]] {
			seen[parts[0]] = true
			refs = append(refs, parts[0])
		}
	}
	if len(refs) == 0 {
		return nil, fmt.Errorf("FETCH_HEAD contains zero merge-marked entries")
	}
	return refs, nil
}

func mapRemoteFetchRef(remoteName, fullMergeRef string, fetchSpecs []string) (string, error) {
	matchRefspec := func(pattern, ref string) (captured string, hasWild bool, matched bool) {
		if !strings.ContainsRune(pattern, '*') {
			return "", false, pattern == ref
		}
		star := strings.IndexByte(pattern, '*')
		if strings.IndexByte(pattern[star+1:], '*') >= 0 {
			return "", true, false
		}
		prefix, suffix := pattern[:star], pattern[star+1:]
		if strings.HasPrefix(ref, prefix) && strings.HasSuffix(ref, suffix) && len(ref) >= len(prefix)+len(suffix) {
			return ref[len(prefix) : len(ref)-len(suffix)], true, true
		}
		return "", true, false
	}

	effectiveSpecs := make([]string, 0, len(fetchSpecs))
	for _, raw := range fetchSpecs {
		if raw == "" {
			effectiveSpecs = nil
			continue
		}
		effectiveSpecs = append(effectiveSpecs, raw)
	}

	for _, raw := range effectiveSpecs {
		if strings.HasPrefix(raw, "^") {
			negPat := strings.TrimPrefix(raw, "^")
			if _, _, ok := matchRefspec(negPat, fullMergeRef); ok {
				return "", fmt.Errorf("remote.%s.fetch negative refspec %q excludes %q", remoteName, raw, fullMergeRef)
			}
		}
	}

	var matches []string
	seen := map[string]bool{}
	for _, raw := range effectiveSpecs {
		if strings.HasPrefix(raw, "^") {
			continue
		}
		colon := strings.IndexByte(raw, ':')
		if colon <= 0 {
			continue
		}
		src := strings.TrimPrefix(raw[:colon], "+")
		dst := raw[colon+1:]
		if dst == "" {
			continue
		}
		captured, hasWild, ok := matchRefspec(src, fullMergeRef)
		if !ok {
			continue
		}
		mapped := dst
		if hasWild {
			if strings.Count(dst, "*") != 1 {
				return "", fmt.Errorf("ambiguous remote.%s.fetch destination %q", remoteName, dst)
			}
			mapped = strings.Replace(dst, "*", captured, 1)
		}
		if !seen[mapped] {
			seen[mapped] = true
			matches = append(matches, mapped)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("multiple remote.%s.fetch refspecs matched %q", remoteName, fullMergeRef)
	}
	if len(effectiveSpecs) == 0 && strings.HasPrefix(fullMergeRef, "refs/heads/") {
		return "refs/remotes/" + remoteName + "/" + strings.TrimPrefix(fullMergeRef, "refs/heads/"), nil
	}
	return "", fmt.Errorf("no remote.%s.fetch refspec maps %q to a local tracking ref", remoteName, fullMergeRef)
}

func resolveBranchUpstreamRefs(res *ResolvedGitTarget, cfgOpts configQueryOptions) (refs []string, configured bool, errMsg string) {
	if !res.BranchKnown || res.Branch == "" {
		return nil, false, "CrossVerify merge gate: cannot determine upstream merge ref on detached HEAD or unknown branch; failing closed."
	}
	qctx := res.configQueryContext()
	mergeVals, err := queryGitConfigGetAll(qctx, cfgOpts, "branch."+res.Branch+".merge")
	if err != nil {
		return nil, false, fmt.Sprintf("CrossVerify merge gate: failed reading branch.%s.merge: %v; failing closed.", res.Branch, err)
	}
	if len(mergeVals) == 0 {
		return nil, false, ""
	}
	remoteName, hasRemote, rerr := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote")
	if rerr != nil {
		return nil, true, fmt.Sprintf("CrossVerify merge gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, rerr)
	}
	if !hasRemote || strings.TrimSpace(remoteName) == "" {
		return nil, true, fmt.Sprintf("CrossVerify merge gate: branch.%s.merge is configured without branch.%s.remote; failing closed.", res.Branch, res.Branch)
	}
	var fetchSpecs []string
	if remoteName != "." {
		var ferr error
		fetchSpecs, ferr = queryGitConfigGetAll(qctx, cfgOpts, "remote."+remoteName+".fetch")
		if ferr != nil {
			return nil, true, fmt.Sprintf("CrossVerify merge gate: failed reading remote.%s.fetch: %v; failing closed.", remoteName, ferr)
		}
	}
	seen := map[string]bool{}
	for _, rawMerge := range mergeVals {
		m := strings.TrimSpace(rawMerge)
		if m == "" {
			return nil, true, fmt.Sprintf("CrossVerify merge gate: empty branch.%s.merge entry; failing closed.", res.Branch)
		}
		fullMerge := m
		if !strings.HasPrefix(fullMerge, "refs/") {
			fullMerge = "refs/heads/" + fullMerge
		}
		tracked := fullMerge
		if remoteName != "." {
			var merr error
			tracked, merr = mapRemoteFetchRef(remoteName, fullMerge, fetchSpecs)
			if merr != nil {
				return nil, true, fmt.Sprintf("CrossVerify merge gate: could not map upstream %q (%v); failing closed.", m, merr)
			}
		}
		if gitResolveCommitSHA(res.RepoRoot, res.GitOpts, tracked) == "" {
			return nil, true, fmt.Sprintf("CrossVerify merge gate: configured upstream tracking ref %q could not be resolved to a local commit; failing closed.", tracked)
		}
		if !seen[tracked] {
			seen[tracked] = true
			refs = append(refs, tracked)
		}
	}
	if len(refs) == 0 {
		return nil, true, fmt.Sprintf("CrossVerify merge gate: branch.%s.merge yielded zero resolvable upstream refs; failing closed.", res.Branch)
	}
	return refs, true, ""
}

func resolveMergeTargets(res *ResolvedGitTarget, mergeRefs []string) {
	resolveMergeTargetsWithConfig(res, mergeRefs, configQueryOptions{})
}

func resolveMergeTargetsWithConfig(res *ResolvedGitTarget, mergeRefs []string, cfgOpts configQueryOptions) {
	if len(mergeRefs) > 0 {
		seen := map[string]bool{}
		var expanded []string
		for _, r := range mergeRefs {
			if r == "FETCH_HEAD" {
				fhRefs, err := parseFetchHeadFile(res.SelectedGitDir)
				if err != nil {
					res.ResolutionErr = fmt.Sprintf("CrossVerify merge gate: failed resolving FETCH_HEAD (%v); failing closed.", err)
					return
				}
				for _, fh := range fhRefs {
					if !seen[fh] {
						seen[fh] = true
						expanded = append(expanded, fh)
					}
				}
				continue
			}
			if r == "@{u}" || r == "@{upstream}" {
				upRefs, configured, errMsg := resolveBranchUpstreamRefs(res, cfgOpts)
				if errMsg != "" {
					res.ResolutionErr = errMsg
					return
				}
				if !configured {
					res.ResolutionErr = fmt.Sprintf("CrossVerify merge gate: %q requested but branch %q has no upstream configured; failing closed.", r, res.Branch)
					return
				}
				for _, ur := range upRefs {
					if !seen[ur] {
						seen[ur] = true
						expanded = append(expanded, ur)
					}
				}
				continue
			}
			if !seen[r] {
				seen[r] = true
				expanded = append(expanded, r)
			}
		}
		res.TargetRefs = expanded
		return
	}
	upRefs, configured, errMsg := resolveBranchUpstreamRefs(res, cfgOpts)
	if errMsg != "" {
		res.ResolutionErr = errMsg
		return
	}
	if configured {
		res.TargetRefs = upRefs
		return
	}
	fetchHeadPath := ""
	if strings.TrimSpace(res.SelectedGitDir) != "" {
		fetchHeadPath = filepath.Join(res.SelectedGitDir, "FETCH_HEAD")
	}
	if fetchHeadPath != "" {
		if _, statErr := os.Stat(fetchHeadPath); statErr == nil {
			fhRefs, err := parseFetchHeadFile(res.SelectedGitDir)
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify merge gate: failed resolving FETCH_HEAD (%v); failing closed.", err)
				return
			}
			res.TargetRefs = fhRefs
			return
		}
	}
	res.ResolutionErr = "CrossVerify merge gate: could not resolve merge source ref; specify an explicit verified branch before merging."
}

func normalizeEnvVarName(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}

var blockedConfigQueryEnv = map[string]bool{
	"GIT_CONFIG":                       true,
	"GIT_EXTERNAL_DIFF":                true,
	"GIT_PAGER":                        true,
	"GIT_SSH_COMMAND":                  true,
	"GIT_SSH":                          true,
	"GIT_ASKPASS":                      true,
	"SSH_ASKPASS":                      true,
	"GIT_PROXY_COMMAND":                true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_COMMON_DIR":                   true,
	"GIT_INDEX_FILE":                   true,
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
}

func isDevNullConfigPath(p string) bool {
	t := strings.TrimSpace(p)
	if t == "" {
		return false
	}
	if t == os.DevNull || t == "/dev/null" {
		return true
	}
	return runtime.GOOS == "windows" && strings.EqualFold(t, "NUL")
}

func needsInvocationConfigContextCheck(opts GitTargetOptions) bool {
	if len(opts.ConfigOverrides) > 0 || len(opts.ConfigEnvOverrides) > 0 || len(opts.ConfigEnvUnset) > 0 || opts.ConfigEnvIgnoreProc {
		return true
	}
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		up := strings.ToUpper(kv[:eq])
		val := kv[eq+1:]
		switch {
		case up == "GIT_CONFIG_GLOBAL", up == "GIT_CONFIG_SYSTEM":
			if strings.TrimSpace(val) != "" && !isDevNullConfigPath(val) {
				return true
			}
		case up == "GIT_CONFIG_PARAMETERS", up == "GIT_CONFIG_COUNT":
			if strings.TrimSpace(val) != "" {
				return true
			}
		case strings.HasPrefix(up, "GIT_CONFIG_KEY_"):
			return true
		}
	}
	return false
}

func normalizeGitConfigContextValue(lowKey, rawVal string, hasVal bool) string {
	normBool := func(s string) string {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true", "yes", "on", "1":
			return "true"
		case "false", "no", "off", "0", "":
			return "false"
		default:
			return strings.TrimSpace(s)
		}
	}
	if isBooleanContextGitConfigKey(lowKey) {
		if !hasVal {
			return "true"
		}
		return normBool(rawVal)
	}
	if lowKey == "core.autocrlf" {
		if !hasVal {
			return "true"
		}
		trimmed := strings.ToLower(strings.TrimSpace(rawVal))
		if trimmed == "input" {
			return "input"
		}
		return normBool(rawVal)
	}
	if !hasVal {
		return ""
	}
	return rawVal
}

func extractContextConfigMap(out string) map[string]string {
	m := make(map[string]string)
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		key := rec
		val := ""
		hasVal := false
		if nl := strings.IndexByte(rec, '\n'); nl >= 0 {
			key = rec[:nl]
			val = rec[nl+1:]
			hasVal = true
		}
		lowKey := strings.ToLower(strings.TrimSpace(key))
		if isContextAffectingGitConfigKey(lowKey) {
			m[lowKey] = normalizeGitConfigContextValue(lowKey, val, hasVal)
		}
	}
	for _, defFalse := range []string{"core.bare", "core.untrackedcache", "core.splitindex", "core.fsmonitor"} {
		if _, ok := m[defFalse]; !ok {
			m[defFalse] = "false"
		}
	}
	if _, ok := m["core.quotepath"]; !ok {
		m["core.quotepath"] = "true"
	}
	return m
}

func checkInvocationConfigContext(qctx configQueryContext, opts GitTargetOptions, actionLabel string) string {
	if !needsInvocationConfigContextCheck(opts) {
		return ""
	}
	invCfg := configQueryOptions{
		Overrides:     opts.ConfigOverrides,
		EnvOverrides:  opts.ConfigEnvOverrides,
		EnvUnset:      opts.ConfigEnvUnset,
		EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
	}
	baseEnvOverrides := map[string]string{}
	baseEnvUnset := map[string]bool{}
	if !opts.ConfigEnvIgnoreProc {
		if v, ok := os.LookupEnv("GIT_CONFIG_GLOBAL"); ok && strings.TrimSpace(v) != "" && !isDevNullConfigPath(v) {
			baseEnvOverrides["GIT_CONFIG_GLOBAL"] = os.DevNull
		}
		if v, ok := os.LookupEnv("GIT_CONFIG_SYSTEM"); ok && strings.TrimSpace(v) != "" && !isDevNullConfigPath(v) {
			baseEnvOverrides["GIT_CONFIG_SYSTEM"] = os.DevNull
		}
		for _, kv := range os.Environ() {
			eq := strings.IndexByte(kv, '=')
			if eq <= 0 {
				continue
			}
			up := strings.ToUpper(kv[:eq])
			if up == "GIT_CONFIG_PARAMETERS" || up == "GIT_CONFIG_COUNT" ||
				strings.HasPrefix(up, "GIT_CONFIG_KEY_") || strings.HasPrefix(up, "GIT_CONFIG_VALUE_") {
				baseEnvUnset[normalizeEnvVarName(kv[:eq])] = true
			}
		}
	}
	baseCfg := configQueryOptions{
		EnvOverrides:  baseEnvOverrides,
		EnvUnset:      baseEnvUnset,
		EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
	}

	baseOut, baseCode, baseErr := runGitConfigListQuery(qctx, baseCfg)
	if baseErr != nil || (baseCode != 0 && baseCode != 1) {
		return fmt.Sprintf("CrossVerify %s gate: failed validating baseline Git configuration (code=%d err=%v); failing closed.", actionLabel, baseCode, baseErr)
	}
	invOut, invCode, invErr := runGitConfigListQuery(qctx, invCfg)
	if invErr != nil || (invCode != 0 && invCode != 1) {
		return fmt.Sprintf("CrossVerify %s gate: failed validating Git invocation configuration (code=%d err=%v); failing closed.", actionLabel, invCode, invErr)
	}

	baseMap := extractContextConfigMap(baseOut)
	invMap := extractContextConfigMap(invOut)
	for k, iv := range invMap {
		bv, ok := baseMap[k]
		if !ok || bv != iv {
			return fmt.Sprintf("CrossVerify %s gate: Git invocation configuration overrides context-affecting setting %q; failing closed.", actionLabel, k)
		}
	}
	for k, bv := range baseMap {
		iv, ok := invMap[k]
		if !ok || bv != iv {
			return fmt.Sprintf("CrossVerify %s gate: Git invocation configuration overrides context-affecting setting %q; failing closed.", actionLabel, k)
		}
	}
	return ""
}

func buildConfigQueryEnv(qctx configQueryContext, cfgOpts configQueryOptions) []string {
	overrideKeys := make(map[string]string, len(cfgOpts.EnvOverrides))
	for k, v := range cfgOpts.EnvOverrides {
		nk := normalizeEnvVarName(k)
		if blockedConfigQueryEnv[nk] {
			continue
		}
		overrideKeys[nk] = v
	}
	unsetKeys := make(map[string]bool, len(cfgOpts.EnvUnset))
	for k, v := range cfgOpts.EnvUnset {
		if v {
			unsetKeys[normalizeEnvVarName(k)] = true
		}
	}

	var env []string
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		rawKey := kv[:eq]
		nk := normalizeEnvVarName(rawKey)
		if blockedConfigQueryEnv[nk] {
			continue
		}
		if cfgOpts.EnvIgnoreProc && isGitConfigEnvKey(rawKey) {
			continue
		}
		if unsetKeys[nk] {
			continue
		}
		if _, replaced := overrideKeys[nk]; replaced {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrideKeys {
		env = append(env, k+"="+v)
	}
	env = append(env,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_PAGER=cat",
	)
	if qctx.RawGitDir != "" {
		env = append(env, "GIT_DIR="+qctx.RawGitDir)
	}
	if qctx.RawWorkTree != "" {
		env = append(env, "GIT_WORK_TREE="+qctx.RawWorkTree)
	}
	return env
}

func execGitConfigArgs(qctx configQueryContext, cfgOpts configQueryOptions, forceHardenedDefaults bool, cfgArgs ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	args := []string{
		"--no-optional-locks",
		"--no-replace-objects",
	}
	if forceHardenedDefaults {
		args = append(args,
			"-c", "core.fsmonitor=false",
			"-c", "core.pager=cat",
			"-c", "core.hooksPath=",
		)
	}
	for _, step := range qctx.CSteps {
		args = append(args, "-C", step)
	}
	for _, kv := range cfgOpts.Overrides {
		if isTrackedGitConfigOverride(kv) {
			args = append(args, "-c", kv)
		}
	}
	args = append(args, "config", "--includes")
	args = append(args, cfgArgs...)

	cmd := exec.CommandContext(ctx, "git", args...)
	if strings.TrimSpace(qctx.BaseDir) != "" {
		cmd.Dir = qctx.BaseDir
	}
	cmd.Env = buildConfigQueryEnv(qctx, cfgOpts)
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return outB.String(), exitErr.ExitCode(), nil
		}
		return outB.String(), -1, err
	}
	return outB.String(), 0, nil
}

func runGitConfigListQuery(qctx configQueryContext, cfgOpts configQueryOptions) (string, int, error) {
	return execGitConfigArgs(qctx, cfgOpts, false, "--list", "-z")
}

// runGitConfigQuery executes read-only `git config --includes` respecting full Git config
// precedence (command -c, worktree/local, global/XDG/GIT_CONFIG_GLOBAL, system) in the exact
// original invocation context (cmd.Dir = BaseDir, ordered -C steps, verbatim GIT_DIR/GIT_WORK_TREE)
// while keeping hooks/filters/fsmonitor/helpers disabled.
func runGitConfigQuery(qctx configQueryContext, cfgOpts configQueryOptions, cfgArgs ...string) (string, int, error) {
	return execGitConfigArgs(qctx, cfgOpts, true, cfgArgs...)
}

func queryGitConfigGet(qctx configQueryContext, cfgOpts configQueryOptions, key string) (string, bool, error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "--get", key)
	if err != nil {
		return "", false, err
	}
	if code == 1 {
		return "", false, nil
	}
	if code != 0 {
		return "", false, fmt.Errorf("git config --get %s exited %d", key, code)
	}
	return strings.TrimSpace(out), true, nil
}

func queryGitConfigGetAll(qctx configQueryContext, cfgOpts configQueryOptions, key string) ([]string, error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "-z", "--get-all", key)
	if err != nil {
		return nil, err
	}
	if code == 1 {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("git config --get-all %s exited %d", key, code)
	}
	parts := strings.Split(out, "\x00")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	vals := make([]string, 0, len(parts))
	for _, p := range parts {
		vals = append(vals, strings.TrimSpace(p))
	}
	return vals, nil
}

func queryGitConfigBoolGet(qctx configQueryContext, cfgOpts configQueryOptions, key string) (val bool, ok bool, err error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "--bool", "--get", key)
	if err != nil {
		return false, false, err
	}
	if code == 1 {
		return false, false, nil
	}
	if code != 0 {
		return false, false, fmt.Errorf("git config --bool --get %s exited %d", key, code)
	}
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	default:
		return false, false, fmt.Errorf("git config --bool --get %s returned unexpected value %q", key, strings.TrimSpace(out))
	}
}

func queryConfiguredRemotes(qctx configQueryContext, cfgOpts configQueryOptions) ([]string, error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "-z", "--get-regexp", `^remote\..+\.(url|pushurl|push|mirror)$`)
	if err != nil {
		return nil, err
	}
	if code == 1 {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("git config --get-regexp remote.* exited %d", code)
	}
	seen := map[string]bool{}
	var remotes []string
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		key := rec
		if nl := strings.IndexByte(rec, '\n'); nl >= 0 {
			key = rec[:nl]
		}
		dotFirst := strings.IndexByte(key, '.')
		dotLast := strings.LastIndexByte(key, '.')
		if dotFirst <= 0 || dotLast <= dotFirst+1 {
			continue
		}
		name := key[dotFirst+1 : dotLast]
		if !seen[name] {
			seen[name] = true
			remotes = append(remotes, name)
		}
	}
	return remotes, nil
}

func resolvePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions) {
	seen := map[string]bool{}
	addRef := func(r string) {
		if r != "" && !seen[r] {
			seen[r] = true
			res.TargetRefs = append(res.TargetRefs, r)
		}
	}
	usedMirrorConfig := resolveBasePushTargets(res, spec, cfgOpts, addRef)
	if res.ResolutionErr != "" || res.DeleteOnly || len(res.TargetRefs) == 0 || spec.hasTags || spec.hasMirror || usedMirrorConfig {
		return
	}
	appendFollowedAnnotatedTags(res, spec, cfgOpts, addRef)
}

func appendFollowedAnnotatedTags(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions, addRef func(string)) {
	follow := false
	switch {
	case spec.followTags > 0:
		follow = true
	case spec.followTags < 0:
		follow = false
	default:
		cfgVal, ok, err := queryGitConfigBoolGet(res.configQueryContext(), cfgOpts, "push.followTags")
		if err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading push.followTags: %v; failing closed.", err)
			return
		}
		follow = ok && cfgVal
	}
	if !follow {
		return
	}

	outgoingCommits := make([]string, 0, len(res.TargetRefs))
	for _, ref := range res.TargetRefs {
		sha := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, ref)
		if sha == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not resolve push target %q while checking --follow-tags; failing closed.", ref)
			return
		}
		outgoingCommits = append(outgoingCommits, sha)
	}

	out, errOut, code, err := sandbox.RunHardenedGitWithOptions(
		context.Background(),
		res.RepoRoot,
		res.GitOpts,
		nil,
		"for-each-ref",
		"--format=%(objecttype)%00%(refname)%00%(*objectname)",
		"refs/tags",
	)
	if err != nil || code != 0 {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate tags for --follow-tags (code=%d err=%v stderr=%s); failing closed.", code, err, strings.TrimSpace(errOut))
		return
	}

	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\x00", 3)
		if len(fields) != 3 {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: malformed git for-each-ref tag entry %q while checking --follow-tags; failing closed.", line)
			return
		}
		objType, refName, peeledOID := fields[0], fields[1], fields[2]
		if objType != "tag" {
			// Lightweight tags (`commit`, etc.) are not pushed by Git --follow-tags.
			continue
		}
		tagCommit := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, refName)
		if peeledOID == "" || tagCommit == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: annotated tag %q cannot be verified as a commit for --follow-tags; failing closed.", refName)
			return
		}
		reachable := false
		for _, outSHA := range outgoingCommits {
			_, mErrOut, mCode, mErr := sandbox.RunHardenedGitWithOptions(context.Background(), res.RepoRoot, res.GitOpts, nil, "merge-base", "--is-ancestor", tagCommit, outSHA)
			if mErr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed checking reachability for annotated tag %q: %v; failing closed.", refName, mErr)
				return
			}
			if mCode == 0 {
				reachable = true
				break
			}
			if mCode != 1 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: git merge-base --is-ancestor failed for %q (exit %d: %s); failing closed.", refName, mCode, strings.TrimSpace(mErrOut))
				return
			}
		}
		if reachable {
			addRef(refName)
		}
	}
}

func resolveBasePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions, addRef func(string)) (usedMirrorConfig bool) {
	if spec.invalidErr != "" {
		res.ResolutionErr = spec.invalidErr
		return false
	}
	if spec.deleteOnly {
		res.DeleteOnly = true
		return false
	}

	forEachRef := func(patterns ...string) ([]string, error) {
		args := append([]string{"for-each-ref", "--format=%(refname)"}, patterns...)
		out, errOut, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), res.RepoRoot, res.GitOpts, nil, args...)
		if err != nil {
			return nil, err
		}
		if code != 0 {
			return nil, fmt.Errorf("git for-each-ref exited %d: %s", code, strings.TrimSpace(errOut))
		}
		var refs []string
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			if t := strings.TrimSpace(line); t != "" {
				refs = append(refs, t)
			}
		}
		return refs, nil
	}

	resolveRefspecSource := func(src string) error {
		if src == "" {
			return nil
		}
		if strings.HasPrefix(src, "^") {
			return fmt.Errorf("CrossVerify push gate: negative push refspec %q is not supported; failing closed.", src)
		}
		if strings.ContainsAny(src, "*?[") {
			var patterns []string
			if strings.HasPrefix(src, "refs/") {
				patterns = []string{src}
			} else {
				patterns = []string{"refs/heads/" + src, "refs/tags/" + src}
			}
			matches, err := forEachRef(patterns...)
			if err != nil {
				return fmt.Errorf("CrossVerify push gate: failed to expand wildcard refspec %q: %v", src, err)
			}
			if len(matches) == 0 {
				return fmt.Errorf("CrossVerify push gate: wildcard refspec %q matched zero local refs; failing closed.", src)
			}
			for _, m := range matches {
				addRef(m)
			}
			return nil
		}
		if gitResolveCommitSHA(res.RepoRoot, res.GitOpts, src) == "" {
			return fmt.Errorf("CrossVerify push gate: could not resolve push ref %q to a local commit. Verify the target branch/ref with crossverify before pushing, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", src)
		}
		addRef(src)
		return nil
	}

	if spec.hasAll || spec.hasTags || spec.hasMirror || len(spec.sourceRefs) > 0 {
		if spec.hasAll {
			refs, err := forEachRef("refs/heads")
			if err != nil || len(refs) == 0 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate local branches for --all (err=%v); failing closed.", err)
				return false
			}
			for _, r := range refs {
				addRef(r)
			}
		}
		if spec.hasTags {
			refs, err := forEachRef("refs/tags")
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate tags for --tags: %v; failing closed.", err)
				return false
			}
			for _, r := range refs {
				addRef(r)
			}
		}
		if spec.hasMirror {
			refs, err := forEachRef("refs")
			if err != nil || len(refs) == 0 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for --mirror (err=%v); failing closed.", err)
				return false
			}
			for _, r := range refs {
				addRef(r)
			}
		}
		for _, src := range spec.sourceRefs {
			if err := resolveRefspecSource(src); err != nil {
				res.ResolutionErr = err.Error()
				return false
			}
		}
		if len(res.TargetRefs) == 0 {
			res.ResolutionErr = "CrossVerify push gate: push resolved to zero verifiable refs; failing closed."
			return false
		}
		return false
	}

	// Implicit push (`git push` or `git push <remote>` with no explicit refspecs).
	qctx := res.configQueryContext()
	var cachedRemotes []string
	var remotesCached bool
	getConfiguredRemotes := func() ([]string, error) {
		if remotesCached {
			return cachedRemotes, nil
		}
		remotes, rerr := queryConfiguredRemotes(qctx, cfgOpts)
		if rerr != nil {
			return nil, rerr
		}
		cachedRemotes = remotes
		remotesCached = true
		return cachedRemotes, nil
	}

	remote := spec.remote
	if remote == "" {
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = "CrossVerify push gate: cannot determine implicit push target on detached HEAD or unknown branch; failing closed."
			return false
		}
		if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".pushRemote"); err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.pushRemote: %v; failing closed.", res.Branch, err)
			return false
		} else if ok && v != "" {
			remote = v
		}
		if remote == "" {
			if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "remote.pushDefault"); err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.pushDefault: %v; failing closed.", err)
				return false
			} else if ok && v != "" {
				remote = v
			}
		}
		if remote == "" {
			if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote"); err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, err)
				return false
			} else if ok && v != "" {
				remote = v
			}
		}
		if remote == "" {
			remotes, rerr := getConfiguredRemotes()
			if rerr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", rerr)
				return false
			}
			for _, candidate := range remotes {
				if candidate == "origin" {
					remote = "origin"
					break
				}
			}
			if remote == "" {
				switch len(remotes) {
				case 0:
					remote = "origin"
				case 1:
					remote = remotes[0]
				default:
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: multiple non-origin remotes (%s) configured with no default push remote; failing closed.", strings.Join(remotes, ", "))
					return false
				}
			}
		}
	}

	if remote != "" && !strings.ContainsAny(remote, "\n\x00") {
		queryRemoteConfig := !strings.ContainsAny(remote, "/\\:")
		if !queryRemoteConfig {
			remotes, rerr := getConfiguredRemotes()
			if rerr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", rerr)
				return false
			}
			for _, r := range remotes {
				if r == remote {
					queryRemoteConfig = true
					break
				}
			}
		}
		if queryRemoteConfig {
			mirror, hasMirror, merr := queryGitConfigBoolGet(qctx, cfgOpts, "remote."+remote+".mirror")
			if merr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.mirror: %v; failing closed.", remote, merr)
				return false
			}
			if hasMirror && mirror {
				refs, err := forEachRef("refs")
				if err != nil || len(refs) == 0 {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for remote.%s.mirror (err=%v); failing closed.", remote, err)
					return false
				}
				for _, r := range refs {
					addRef(r)
				}
				return true
			}
			pushSpecs, err := queryGitConfigGetAll(qctx, cfgOpts, "remote."+remote+".push")
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.push: %v; failing closed.", remote, err)
				return false
			}
			if len(pushSpecs) > 0 {
				sawDeleteSpec := false
				for _, rawSpec := range pushSpecs {
					if rawSpec == "" || strings.HasPrefix(rawSpec, "^") || strings.Count(rawSpec, ":") > 1 {
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: ambiguous or unsupported remote.%s.push refspec %q; failing closed.", remote, rawSpec)
						return false
					}
					colon := strings.IndexByte(rawSpec, ':')
					hasColon := colon >= 0
					src := rawSpec
					dst := ""
					if hasColon {
						src = rawSpec[:colon]
						dst = rawSpec[colon+1:]
					}
					src = strings.TrimPrefix(src, "+")
					if src == "" {
						if hasColon && dst == "" {
							res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push contains matching refspec %q; failing closed.", remote, rawSpec)
							return false
						}
						if hasColon && dst != "" {
							sawDeleteSpec = true
							continue
						}
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push contains invalid empty refspec %q; failing closed.", remote, rawSpec)
						return false
					}
					if err := resolveRefspecSource(src); err != nil {
						res.ResolutionErr = err.Error()
						return false
					}
				}
				if len(res.TargetRefs) == 0 {
					if sawDeleteSpec {
						res.DeleteOnly = true
						return false
					}
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push yielded no verifiable local source refs; failing closed.", remote)
					return false
				}
				return false
			}
		}
	}

	pushDefaultRaw, hasPD, err := queryGitConfigGet(qctx, cfgOpts, "push.default")
	if err != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading push.default: %v; failing closed.", err)
		return false
	}
	pushDefault := "simple"
	if hasPD && pushDefaultRaw != "" {
		pushDefault = strings.ToLower(strings.TrimSpace(pushDefaultRaw))
	}

	switch pushDefault {
	case "nothing":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'nothing'; specify an explicit verified refspec before pushing."
		return false
	case "matching":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'matching', which depends on remote refs and cannot be verified unambiguously before push. Specify an explicit refspec and audit before pushing."
		return false
	case "current", "simple", "upstream", "tracking":
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q cannot resolve branch on detached HEAD or unknown branch; failing closed.", pushDefault)
			return false
		}
		ref := "refs/heads/" + res.Branch
		if gitResolveCommitSHA(res.RepoRoot, res.GitOpts, ref) == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: branch %q has no resolvable commit to push; failing closed.", res.Branch)
			return false
		}
		addRef(ref)
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: unsupported push.default=%q; failing closed.", pushDefault)
	}
	return false
}

func gitResolveSymbolicFullRef(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	if strings.TrimSpace(ref) == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--symbolic-full-name", ref)
	if err != nil || code != 0 {
		return ""
	}
	s := strings.TrimSpace(out)
	if strings.HasPrefix(s, "refs/") {
		return s
	}
	return ""
}

func populateTargetRefSpecs(res *ResolvedGitTarget) {
	if res == nil || res.ResolutionErr != "" || len(res.TargetRefs) == 0 {
		if res != nil {
			res.TargetRefSpecs = nil
		}
		return
	}
	specs := make([]TargetRefSpec, 0, len(res.TargetRefs))
	for _, r := range res.TargetRefs {
		symRef := gitResolveSymbolicFullRef(res.RepoRoot, res.GitOpts, r)
		commitSHA := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, r)
		if commitSHA == "" {
			specs = append(specs, TargetRefSpec{Ref: symRef, CommitSHA: r})
			continue
		}
		specs = append(specs, TargetRefSpec{Ref: symRef, CommitSHA: commitSHA})
	}
	res.TargetRefSpecs = specs
}
