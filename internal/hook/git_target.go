package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
)

type GitTargetOptions struct {
	WorkDir         string
	GitDir          string
	WorkTree        string
	IndexFile       string
	ConfigOverrides []string
}

type ResolvedGitTarget struct {
	RepoRoot       string
	SelectedGitDir string
	GitOpts        sandbox.GitRunOptions
	Branch         string
	BranchKnown    bool
	TargetRefs     []string
	DeleteOnly     bool
	ResolutionErr  string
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
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--absolute-git-dir")
	if err != nil || code != 0 {
		return ""
	}
	gd := strings.TrimSpace(out)
	if gd == "" {
		return ""
	}
	return filepath.FromSlash(gd)
}

// currentGitBranchWithOptions returns the positively identified local branch name and known=true.
// On detached HEAD, empty branch, non-Git workspace, or Git error, it returns ("", false) so
// callers fail closed instead of treating unknown/detached HEAD as an exempt feature branch.
func currentGitBranchWithOptions(dir string, opts sandbox.GitRunOptions) (string, bool) {
	if strings.TrimSpace(dir) == "" {
		return "", false
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil || code != 0 {
		return "", false
	}
	b := strings.TrimSpace(out)
	if b == "" || b == "HEAD" {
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

func resolveRepoContext(opts GitTargetOptions, actionLabel string) ResolvedGitTarget {
	discoveryDir := opts.WorkDir
	if strings.TrimSpace(discoveryDir) == "" {
		discoveryDir = opts.WorkTree
	}
	if strings.TrimSpace(discoveryDir) == "" {
		return ResolvedGitTarget{
			ResolutionErr: fmt.Sprintf("CrossVerify %s gate: workspace directory is empty; failing closed.", actionLabel),
		}
	}

	activeIndex := resolveActiveGitIndexPath(opts.IndexFile, discoveryDir)
	activeGitDir := resolveActiveGitIndexPath(opts.GitDir, discoveryDir)
	activeWorkTree := resolveActiveGitIndexPath(opts.WorkTree, discoveryDir)

	gitOpts := sandbox.GitRunOptions{
		IndexFile: activeIndex,
		GitDir:    activeGitDir,
		WorkTree:  activeWorkTree,
	}

	selectedGitDir := resolveGitDirWithOptions(discoveryDir, gitOpts)
	if (activeGitDir != "" || activeWorkTree != "") && selectedGitDir == "" {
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

	repoRoot := activeWorkTree
	if repoRoot == "" {
		if top := resolveGitRootWithOptions(discoveryDir, gitOpts); top != "" {
			repoRoot = top
		} else {
			repoRoot = discoveryDir
		}
	}
	if gitOpts.GitDir == "" && selectedGitDir != "" && gitOpts.WorkTree != "" {
		gitOpts.GitDir = selectedGitDir
	}

	if _, err := config.NormalizeWorkspacePath(repoRoot); err != nil {
		return ResolvedGitTarget{
			ResolutionErr: fmt.Sprintf("CrossVerify %s gate: could not normalize workspace path %q: %v", actionLabel, repoRoot, err),
		}
	}

	branch, branchKnown := currentGitBranchWithOptions(discoveryDir, sandbox.GitRunOptions{
		GitDir:   activeGitDir,
		WorkTree: activeWorkTree,
	})

	return ResolvedGitTarget{
		RepoRoot:       repoRoot,
		SelectedGitDir: selectedGitDir,
		GitOpts:        gitOpts,
		Branch:         branch,
		BranchKnown:    branchKnown,
	}
}

// ResolveGitTarget resolves repository paths, branch identity, and target refs for a gated
// Git action, failing closed on path normalization errors, detached/unknown branches, or
// ambiguous push/merge targets.
func ResolveGitTarget(opts GitTargetOptions, action DeliveryAction, pushSpec pushTargetSpec, mergeRefs []string, branchHint string, branchHintCreated bool) ResolvedGitTarget {
	actionLabel := string(action)
	if actionLabel == "" {
		actionLabel = "delivery"
	}
	res := resolveRepoContext(opts, actionLabel)
	if res.ResolutionErr != "" {
		return res
	}

	if branchHint != "" {
		if branchHintCreated || isProtectedTrunkBranch(branchHint) || gitLocalBranchExists(res.RepoRoot, res.GitOpts, branchHint) {
			res.Branch = branchHint
			res.BranchKnown = true
		}
	}

	switch action {
	case DeliveryCommit:
		return res
	case DeliveryPush:
		resolvePushTargets(&res, pushSpec, opts.ConfigOverrides)
		return res
	case DeliveryMerge:
		resolveMergeTargets(&res, mergeRefs)
		return res
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify gate: unsupported delivery action %q; failing closed.", action)
		return res
	}
}

func resolveMergeTargets(res *ResolvedGitTarget, mergeRefs []string) {
	if len(mergeRefs) > 0 {
		res.TargetRefs = append([]string(nil), mergeRefs...)
		return
	}
	for _, fallbackRef := range []string{"@{u}", "FETCH_HEAD"} {
		if gitResolveCommitSHA(res.RepoRoot, res.GitOpts, fallbackRef) != "" {
			res.TargetRefs = []string{fallbackRef}
			return
		}
	}
	res.ResolutionErr = "CrossVerify merge gate: could not resolve merge source ref; specify an explicit verified branch before merging."
}

var blockedConfigQueryEnv = map[string]bool{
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

// runGitConfigQuery executes read-only `git config --includes` respecting full Git config
// precedence (command -c, worktree/local, global/XDG/GIT_CONFIG_GLOBAL, system) while keeping
// hooks/filters/fsmonitor/helpers disabled and isolating GIT_DIR/GIT_WORK_TREE to gitOpts.
func runGitConfigQuery(dir string, gitOpts sandbox.GitRunOptions, configOverrides []string, cfgArgs ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var env []string
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		if blockedConfigQueryEnv[strings.ToUpper(kv[:eq])] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_PROTOCOL_FROM_USER=0",
	)
	if gitOpts.GitDir != "" {
		env = append(env, "GIT_DIR="+gitOpts.GitDir)
	}
	if gitOpts.WorkTree != "" {
		env = append(env, "GIT_WORK_TREE="+gitOpts.WorkTree)
	}

	args := []string{
		"--no-optional-locks",
		"--no-replace-objects",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.hooksPath=",
	}
	for _, kv := range configOverrides {
		if isAllowedPushConfigOverride(kv) {
			args = append(args, "-c", kv)
		}
	}
	args = append(args, "-C", dir, "config", "--includes")
	args = append(args, cfgArgs...)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = env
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

func queryGitConfigGet(dir string, gitOpts sandbox.GitRunOptions, overrides []string, key string) (string, bool, error) {
	out, code, err := runGitConfigQuery(dir, gitOpts, overrides, "--get", key)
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

func queryGitConfigGetAll(dir string, gitOpts sandbox.GitRunOptions, overrides []string, key string) ([]string, error) {
	out, code, err := runGitConfigQuery(dir, gitOpts, overrides, "--get-all", key)
	if err != nil {
		return nil, err
	}
	if code == 1 {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("git config --get-all %s exited %d", key, code)
	}
	var vals []string
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			vals = append(vals, t)
		}
	}
	return vals, nil
}

func resolvePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, configOverrides []string) {
	if spec.invalidErr != "" {
		res.ResolutionErr = spec.invalidErr
		return
	}
	if spec.deleteOnly {
		res.DeleteOnly = true
		return
	}

	seen := map[string]bool{}
	addRef := func(r string) {
		if r != "" && !seen[r] {
			seen[r] = true
			res.TargetRefs = append(res.TargetRefs, r)
		}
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
			return fmt.Errorf("CrossVerify push gate: could not resolve push ref %q to a local commit. Verify the target branch/ref with crossverify before pushing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", src)
		}
		addRef(src)
		return nil
	}

	if spec.hasAll || spec.hasTags || spec.hasMirror || len(spec.sourceRefs) > 0 {
		if spec.hasAll {
			refs, err := forEachRef("refs/heads")
			if err != nil || len(refs) == 0 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate local branches for --all (err=%v); failing closed.", err)
				return
			}
			for _, r := range refs {
				addRef(r)
			}
		}
		if spec.hasTags {
			refs, err := forEachRef("refs/tags")
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate tags for --tags: %v; failing closed.", err)
				return
			}
			for _, r := range refs {
				addRef(r)
			}
		}
		if spec.hasMirror {
			refs, err := forEachRef("refs")
			if err != nil || len(refs) == 0 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for --mirror (err=%v); failing closed.", err)
				return
			}
			for _, r := range refs {
				addRef(r)
			}
		}
		for _, src := range spec.sourceRefs {
			if err := resolveRefspecSource(src); err != nil {
				res.ResolutionErr = err.Error()
				return
			}
		}
		if len(res.TargetRefs) == 0 {
			res.ResolutionErr = "CrossVerify push gate: push resolved to zero verifiable refs; failing closed."
			return
		}
		return
	}

	// Implicit push (`git push` or `git push <remote>` with no explicit refspecs).
	remote := spec.remote
	if remote == "" {
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = "CrossVerify push gate: cannot determine implicit push target on detached HEAD or unknown branch; failing closed."
			return
		}
		if v, ok, err := queryGitConfigGet(res.RepoRoot, res.GitOpts, configOverrides, "branch."+res.Branch+".pushRemote"); err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.pushRemote: %v; failing closed.", res.Branch, err)
			return
		} else if ok && v != "" {
			remote = v
		}
		if remote == "" {
			if v, ok, err := queryGitConfigGet(res.RepoRoot, res.GitOpts, configOverrides, "remote.pushDefault"); err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.pushDefault: %v; failing closed.", err)
				return
			} else if ok && v != "" {
				remote = v
			}
		}
		if remote == "" {
			if v, ok, err := queryGitConfigGet(res.RepoRoot, res.GitOpts, configOverrides, "branch."+res.Branch+".remote"); err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, err)
				return
			} else if ok && v != "" {
				remote = v
			}
		}
		if remote == "" {
			remote = "origin"
		}
	}

	if remote != "" && !strings.ContainsAny(remote, "/\\:\n\x00") {
		pushSpecs, err := queryGitConfigGetAll(res.RepoRoot, res.GitOpts, configOverrides, "remote."+remote+".push")
		if err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.push: %v; failing closed.", remote, err)
			return
		}
		if len(pushSpecs) > 0 {
			sawDeleteSpec := false
			for _, rawSpec := range pushSpecs {
				if rawSpec == "" || strings.HasPrefix(rawSpec, "^") || strings.Count(rawSpec, ":") > 1 {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: ambiguous or unsupported remote.%s.push refspec %q; failing closed.", remote, rawSpec)
					return
				}
				src := rawSpec
				if colon := strings.IndexByte(rawSpec, ':'); colon >= 0 {
					src = rawSpec[:colon]
				}
				src = strings.TrimPrefix(src, "+")
				if src == "" {
					sawDeleteSpec = true
					continue
				}
				if err := resolveRefspecSource(src); err != nil {
					res.ResolutionErr = err.Error()
					return
				}
			}
			if len(res.TargetRefs) == 0 {
				if sawDeleteSpec {
					res.DeleteOnly = true
					return
				}
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push yielded no verifiable local source refs; failing closed.", remote)
				return
			}
			return
		}
	}

	pushDefaultRaw, hasPD, err := queryGitConfigGet(res.RepoRoot, res.GitOpts, configOverrides, "push.default")
	if err != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading push.default: %v; failing closed.", err)
		return
	}
	pushDefault := "simple"
	if hasPD && pushDefaultRaw != "" {
		pushDefault = strings.ToLower(strings.TrimSpace(pushDefaultRaw))
	}

	switch pushDefault {
	case "nothing":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'nothing'; specify an explicit verified refspec before pushing."
		return
	case "matching":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'matching', which depends on remote refs and cannot be verified unambiguously before push. Specify an explicit refspec and audit before pushing."
		return
	case "current", "simple", "upstream", "tracking":
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q cannot resolve branch on detached HEAD or unknown branch; failing closed.", pushDefault)
			return
		}
		ref := "refs/heads/" + res.Branch
		if gitResolveCommitSHA(res.RepoRoot, res.GitOpts, ref) == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: branch %q has no resolvable commit to push; failing closed.", res.Branch)
			return
		}
		addRef(ref)
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: unsupported push.default=%q; failing closed.", pushDefault)
	}
}
