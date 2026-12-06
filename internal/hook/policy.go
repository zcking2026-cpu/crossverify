package hook

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/session"
)

// EffectiveHookPolicy holds the resolved operator Git hook policy for a single
// PreToolUse, pre-commit, or pre-push evaluation.
type EffectiveHookPolicy struct {
	Mode                      string
	ProtectedBranches         []string
	ProtectedRefPatterns      []string
	PassTTL                   time.Duration
	HumanApprovalTTL          time.Duration
	GateNonProtectedForcePush bool
	GateNonProtectedDeletes   bool
	ConfigSource              string
}

// ResolveEffectiveHookPolicy resolves operator Git policy from environment variables
// and the optional absolute operator config.yaml path, failing closed on conflicting
// or invalid settings.
func ResolveEffectiveHookPolicy(policyConfigPath string) (EffectiveHookPolicy, DenialCode, string) {
	eff, err := config.ResolveEffectiveGitPolicy(policyConfigPath)
	if err != nil {
		if errors.Is(err, config.ErrGitPolicyConflict) {
			msg := strings.TrimPrefix(err.Error(), config.ErrGitPolicyConflict.Error()+": ")
			return EffectiveHookPolicy{}, DenialConfigConflict,
				fmt.Sprintf("CrossVerify policy [%s]: %s", DenialConfigConflict, msg)
		}
		msg := strings.TrimPrefix(err.Error(), config.ErrGitPolicyInvalid.Error()+": ")
		return EffectiveHookPolicy{}, DenialConfigInvalid,
			fmt.Sprintf("CrossVerify policy [%s]: %s", DenialConfigInvalid, msg)
	}
	return EffectiveHookPolicy{
		Mode:                      eff.Mode,
		ProtectedBranches:         eff.ProtectedBranches,
		ProtectedRefPatterns:      eff.ProtectedRefPatterns,
		PassTTL:                   eff.PassTTL,
		HumanApprovalTTL:          eff.HumanTTL,
		GateNonProtectedForcePush: eff.GateNonProtectedForcePush,
		GateNonProtectedDeletes:   eff.GateNonProtectedDeletes,
		ConfigSource:              eff.ConfigSource,
	}, DenialNone, ""
}

// resolvePolicyConfigPathForHook selects the operator config path hermetically:
//   - explicit non-empty policyConfigPath is returned verbatim (validated by ResolveEffectiveHookPolicy)
//   - default/empty sessionsDir uses config.OperatorConfigPath() (failing closed on error)
//   - custom/test sessionsDir returns "" so neither the host developer's operator config nor
//     an untrusted sibling config.yaml next to CROSSVERIFY_SESSIONS_DIR can downgrade hook policy.
func resolvePolicyConfigPathForHook(sessionsDir, explicitPolicyConfigPath string) (string, DenialCode, string) {
	if p := strings.TrimSpace(explicitPolicyConfigPath); p != "" {
		return p, DenialNone, ""
	}
	trimmedSess := strings.TrimSpace(sessionsDir)
	isDefault := trimmedSess == ""
	if !isDefault {
		defSess := session.DefaultSessionsDir()
		if defSess != "" {
			normSess, err1 := config.NormalizeWorkspacePath(trimmedSess)
			normDef, err2 := config.NormalizeWorkspacePath(defSess)
			if err1 == nil && err2 == nil && equalNormalizedPaths(normSess, normDef) {
				isDefault = true
			}
		}
	}
	if isDefault {
		opPath, err := config.OperatorConfigPath()
		if err != nil {
			return "", DenialConfigInvalid,
				fmt.Sprintf("CrossVerify policy [%s]: failed resolving operator config path: %v; failing closed.", DenialConfigInvalid, err)
		}
		return opPath, DenialNone, ""
	}
	return "", DenialNone, ""
}

func matchesProtectedLocalBranch(policy EffectiveHookPolicy, branch string) bool {
	b := strings.TrimSpace(branch)
	if b == "" {
		return false
	}
	return config.MatchesProtectedRef("refs/heads/"+b, policy.ProtectedBranches, policy.ProtectedRefPatterns)
}

func shouldGateCommit(policy EffectiveHookPolicy, resolved *ResolvedGitTarget) bool {
	if resolved == nil {
		return true
	}
	switch policy.Mode {
	case config.GitPolicyModeAdvisory:
		return false
	case config.GitPolicyModeStrict:
		return true
	case config.GitPolicyModeProtected:
		if resolved.ResolutionErr != "" {
			return true
		}
		switch resolved.BranchState {
		case BranchStateDetachedConfirmed:
			return false
		case BranchStateNamed:
			return matchesProtectedLocalBranch(policy, resolved.Branch)
		default: // BranchStateUnknownOrAmbiguous, BranchStateResolutionFailed
			return true
		}
	default: // config.GitPolicyModeLegacy
		return resolved.ResolutionErr != "" || !resolved.BranchKnown || matchesProtectedLocalBranch(policy, resolved.Branch)
	}
}

func shouldGateMerge(policy EffectiveHookPolicy, resolved *ResolvedGitTarget) bool {
	if resolved == nil {
		return true
	}
	switch policy.Mode {
	case config.GitPolicyModeAdvisory:
		return false
	case config.GitPolicyModeStrict:
		return true
	case config.GitPolicyModeProtected:
		return resolved.ResolutionErr != "" || resolved.BranchState != BranchStateNamed || matchesProtectedLocalBranch(policy, resolved.Branch)
	default: // config.GitPolicyModeLegacy
		return resolved.ResolutionErr != "" || !resolved.BranchKnown || matchesProtectedLocalBranch(policy, resolved.Branch)
	}
}

func evaluatePushPolicy(policy EffectiveHookPolicy, resolved *ResolvedGitTarget) (gated bool, deleteProtected bool) {
	if resolved == nil {
		return true, false
	}
	switch policy.Mode {
	case config.GitPolicyModeAdvisory:
		return false, false
	case config.GitPolicyModeLegacy:
		return resolved.ResolutionErr != "" || !resolved.DeleteOnly, false
	case config.GitPolicyModeStrict:
		if resolved.HasMirrorOrPrune {
			gated = true
		}
		for _, d := range resolved.DeletedRefSpecs {
			if d.UnqualifiedDeleteDest {
				gated = true
				continue
			}
			if config.MatchesProtectedRef(d.RemoteRef, policy.ProtectedBranches, policy.ProtectedRefPatterns) {
				deleteProtected = true
				gated = true
			} else if policy.GateNonProtectedDeletes {
				gated = true
			}
		}
		if resolved.ResolutionErr != "" || !resolved.DeleteOnly {
			gated = true
		}
		return gated, deleteProtected
	case config.GitPolicyModeProtected:
		if resolved.ResolutionErr != "" || resolved.HasMirrorOrPrune {
			gated = true
		}
		for _, d := range resolved.DeletedRefSpecs {
			if d.UnqualifiedDeleteDest {
				gated = true
				continue
			}
			if config.MatchesProtectedRef(d.RemoteRef, policy.ProtectedBranches, policy.ProtectedRefPatterns) {
				gated = true
				deleteProtected = true
			} else if policy.GateNonProtectedDeletes {
				gated = true
			}
		}
		for _, sp := range resolved.TargetRefSpecs {
			dest := sp.RemoteRef
			if dest == "" {
				dest = sp.Ref
			}
			if dest == "" || config.MatchesProtectedRef(dest, policy.ProtectedBranches, policy.ProtectedRefPatterns) {
				gated = true
				continue
			}
			if policy.GateNonProtectedForcePush {
				if sp.ForceFlag || sp.IsNonFastForward {
					gated = true
				} else if sp.RemoteOID != "" && !isAllZeroOID(sp.RemoteOID) && !sp.RemoteAncestryKnown {
					gated = true
				}
			}
		}
		if !gated && len(resolved.TargetRefSpecs) == 0 && len(resolved.DeletedRefSpecs) == 0 && !resolved.DeleteOnly {
			gated = true
		}
		return gated, deleteProtected
	default:
		return true, false
	}
}

func gatedDeletedPushRefs(policy EffectiveHookPolicy, resolved *ResolvedGitTarget) []TargetRefSpec {
	if resolved == nil || len(resolved.DeletedRefSpecs) == 0 {
		return nil
	}
	gateNonProt := (policy.Mode == config.GitPolicyModeProtected || policy.Mode == config.GitPolicyModeStrict) && policy.GateNonProtectedDeletes
	var out []TargetRefSpec
	for _, d := range resolved.DeletedRefSpecs {
		isProt := config.MatchesProtectedRef(d.RemoteRef, policy.ProtectedBranches, policy.ProtectedRefPatterns)
		if isProt || gateNonProt {
			out = append(out, d)
		}
	}
	return out
}
