package hook

import "strings"

type DeliveryAction string

const (
	DeliveryCommit DeliveryAction = "commit"
	DeliveryPush   DeliveryAction = "push"
	DeliveryMerge  DeliveryAction = "merge"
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

type BranchResolutionState int

const (
	BranchStateUnknownOrAmbiguous BranchResolutionState = iota
	BranchStateNamed
	BranchStateDetachedConfirmed
	BranchStateResolutionFailed
)

type TargetRefSpec struct {
	Ref                   string
	RemoteRef             string
	CommitSHA             string
	TreeSHA               string
	RemoteOID             string
	LeaseOID              string
	IsDelete              bool
	UnqualifiedDeleteDest bool
	RawDeleteDest         string
	ForceFlag             bool
	ExplicitForceFlag     bool
	UnsafeLease           bool
	RemoteAncestryKnown   bool
	IsNonFastForward      bool
}

func isProtectedTrunkBranch(branch string) bool {
	b := strings.TrimSpace(branch)
	return strings.EqualFold(b, "main") || strings.EqualFold(b, "master")
}

func isIncludePathConfigKey(lowKey string) bool {
	return lowKey == "include.path" || (strings.HasPrefix(lowKey, "includeif.") && strings.HasSuffix(lowKey, ".path"))
}

func isContextAffectingGitConfigKey(lowKey string) bool {
	switch lowKey {
	case "core.worktree", "core.bare", "core.filemode",
		"core.ignorecase", "core.precomposeunicode", "core.symlinks",
		"core.autocrlf", "core.eol", "core.safecrlf",
		"core.excludesfile", "core.attributesfile",
		"core.fsmonitor", "core.untrackedcache", "core.splitindex",
		"core.hookspath", "core.quotepath", "core.repositoryformatversion":
		return true
	}
	return strings.HasPrefix(lowKey, "extensions.")
}

func isBooleanContextGitConfigKey(lowKey string) bool {
	switch lowKey {
	case "core.bare", "core.filemode", "core.ignorecase", "core.precomposeunicode",
		"core.symlinks", "core.fsmonitor", "core.untrackedcache", "core.splitindex", "core.quotepath":
		return true
	}
	return false
}

func isAllowedPushConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(kv[:eq]))
	return strings.HasPrefix(lowKey, "push.") ||
		strings.HasPrefix(lowKey, "remote.") ||
		strings.HasPrefix(lowKey, "branch.") ||
		isIncludePathConfigKey(lowKey)
}

func isTrackedGitConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(kv[:eq]))
	return isAllowedPushConfigOverride(kv) || isContextAffectingGitConfigKey(lowKey)
}
