package hook

import (
	"fmt"

	"crossverify/internal/sandbox"
)

func cloneResolvedGitTarget(src ResolvedGitTarget) ResolvedGitTarget {
	cp := src
	if src.GitOpts.CSteps != nil {
		cp.GitOpts.CSteps = append([]string(nil), src.GitOpts.CSteps...)
	}
	if src.ConfigCSteps != nil {
		cp.ConfigCSteps = append([]string(nil), src.ConfigCSteps...)
	}
	if src.TargetRefs != nil {
		cp.TargetRefs = append([]string(nil), src.TargetRefs...)
	}
	if src.TargetRefSpecs != nil {
		cp.TargetRefSpecs = append([]TargetRefSpec(nil), src.TargetRefSpecs...)
	}
	if src.DeletedRefSpecs != nil {
		cp.DeletedRefSpecs = append([]TargetRefSpec(nil), src.DeletedRefSpecs...)
	}
	return cp
}

// ResolveGitTarget resolves repository paths, branch identity, and target refs for a gated
// Git action, failing closed on path normalization errors, detached/unknown branches, or
// ambiguous push/merge targets.
func ResolveGitTarget(opts GitTargetOptions, action DeliveryAction, pushSpec pushTargetSpec, mergeRefs []string, branchHint string, branchHintCreated, branchHintDetached bool) ResolvedGitTarget {
	actionLabel := string(action)
	if actionLabel == "" {
		actionLabel = "delivery"
	}
	base := resolveRepoContext(opts, actionLabel)
	return resolveGitTargetWithContext(base, opts, action, pushSpec, mergeRefs, branchHint, branchHintCreated, branchHintDetached)
}

func resolveGitTargetWithContext(base ResolvedGitTarget, opts GitTargetOptions, action DeliveryAction, pushSpec pushTargetSpec, mergeRefs []string, branchHint string, branchHintCreated, branchHintDetached bool) ResolvedGitTarget {
	res := cloneResolvedGitTarget(base)
	if res.ResolutionErr != "" {
		return res
	}

	if branchHintDetached {
		res.Branch = ""
		res.BranchKnown = false
		res.BranchState = BranchStateUnknownOrAmbiguous
	} else if branchHint != "" {
		if branchHintCreated || isProtectedTrunkBranch(branchHint) || gitLocalBranchExists(res.RepoRoot, res.GitOpts, branchHint) {
			res.Branch = branchHint
			res.BranchKnown = true
			res.BranchState = BranchStateNamed
		} else {
			res.Branch = ""
			res.BranchKnown = false
			res.BranchState = BranchStateUnknownOrAmbiguous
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
		treeSHA := gitResolveTreeSHA(res.RepoRoot, res.GitOpts, commitSHA)
		specs = append(specs, TargetRefSpec{Ref: symRef, CommitSHA: commitSHA, TreeSHA: treeSHA})
	}
	res.TargetRefSpecs = specs
}

func peelPushTargetRefSpecs(repoRoot string, gitOpts sandbox.GitRunOptions, specs []TargetRefSpec) {
	for i := range specs {
		if specs[i].Ref == "HEAD" {
			specs[i].Ref = gitResolveSymbolicHEAD(repoRoot, gitOpts)
		}
		lookup := specs[i].CommitSHA
		if lookup == "" {
			lookup = specs[i].Ref
		}
		if lookup == "" {
			continue
		}
		if peeledCommit := gitResolveCommitSHA(repoRoot, gitOpts, lookup); peeledCommit != "" {
			specs[i].CommitSHA = peeledCommit
			if peeledTree := gitResolveTreeSHA(repoRoot, gitOpts, peeledCommit); peeledTree != "" {
				specs[i].TreeSHA = peeledTree
			}
		}
	}
}
