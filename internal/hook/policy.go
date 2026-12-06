package hook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
	rawHookMode := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE"))
	strictEnv := strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"

	// 1. Check conflicting env settings FIRST.
	if rawHookMode != "" && !strings.EqualFold(rawHookMode, config.GitPolicyModeStrict) && strictEnv {
		return EffectiveHookPolicy{}, DenialConfigConflict,
			"CrossVerify policy [CONFIG_CONFLICT]: conflicting CROSSVERIFY_HOOK_MODE and CROSSVERIFY_STRICT_COMMIT_GATE=1; failing closed."
	}

	// 2. Validate CROSSVERIFY_HOOK_MODE if set.
	envMode, err := config.ValidateGitPolicyMode(rawHookMode)
	if err != nil {
		return EffectiveHookPolicy{}, DenialConfigInvalid,
			fmt.Sprintf("CrossVerify policy [%s]: invalid CROSSVERIFY_HOOK_MODE: %v; failing closed.", DenialConfigInvalid, err)
	}
	if envMode == "" && strictEnv {
		envMode = config.GitPolicyModeStrict
	}

	// 3. Validate and load operator config if path is provided.
	var cfg *config.Config
	configSource := ""
	trimmedPath := strings.TrimSpace(policyConfigPath)
	if trimmedPath != "" {
		if !filepath.IsAbs(trimmedPath) {
			return EffectiveHookPolicy{}, DenialConfigInvalid,
				fmt.Sprintf("CrossVerify policy [%s]: operator policy config path %q must be absolute; failing closed.", DenialConfigInvalid, trimmedPath)
		}
		rawCfg, loadErr := config.LoadRaw(trimmedPath)
		if loadErr != nil {
			if !errors.Is(loadErr, os.ErrNotExist) {
				return EffectiveHookPolicy{}, DenialConfigInvalid,
					fmt.Sprintf("CrossVerify policy [%s]: failed loading operator config %q: %v; failing closed.", DenialConfigInvalid, trimmedPath, loadErr)
			}
		} else {
			resolvedCfg, _, resErr := rawCfg.Resolve()
			if resErr != nil {
				return EffectiveHookPolicy{}, DenialConfigInvalid,
					fmt.Sprintf("CrossVerify policy [%s]: invalid operator config %q: %v; failing closed.", DenialConfigInvalid, trimmedPath, resErr)
			}
			cfg = resolvedCfg
			configSource = filepath.Clean(trimmedPath)
		}
	}

	// 4. Mode precedence: non-conflicting env > operator config.yaml > protected default.
	// Protected mode allows ordinary feature-branch commits and pushes without friction while
	// keeping protected branches (main/master) and protected ref patterns guarded.
	mode := config.GitPolicyModeProtected
	if cfg != nil && cfg.GitPolicy.Mode != "" {
		mode = cfg.GitPolicy.Mode
	}
	if envMode != "" {
		mode = envMode
		if configSource == "" {
			configSource = "env"
		}
	}
	if configSource == "" {
		configSource = "default"
	}

	// 5. ProtectedBranches: CROSSVERIFY_PROTECTED_BRANCHES env > config > defaults.
	var protectedBranches []string
	if rawEnvBranches := strings.TrimSpace(os.Getenv("CROSSVERIFY_PROTECTED_BRANCHES")); rawEnvBranches != "" {
		parts := strings.Split(rawEnvBranches, ",")
		parsed := make([]string, 0, len(parts))
		for _, p := range parts {
			parsed = append(parsed, strings.TrimSpace(p))
		}
		if verr := config.ValidateGitPolicy(&config.GitPolicyConfig{ProtectedBranches: parsed}); verr != nil {
			return EffectiveHookPolicy{}, DenialConfigInvalid,
				fmt.Sprintf("CrossVerify policy [%s]: invalid CROSSVERIFY_PROTECTED_BRANCHES: %v; failing closed.", DenialConfigInvalid, verr)
		}
		protectedBranches = parsed
	} else if cfg != nil && len(cfg.GitPolicy.ProtectedBranches) > 0 {
		protectedBranches = append([]string(nil), cfg.GitPolicy.ProtectedBranches...)
	} else {
		protectedBranches = config.DefaultProtectedBranches()
	}

	// 6. ProtectedRefPatterns from operator config.
	var protectedRefPatterns []string
	if cfg != nil && len(cfg.GitPolicy.ProtectedRefPatterns) > 0 {
		protectedRefPatterns = append([]string(nil), cfg.GitPolicy.ProtectedRefPatterns...)
	}

	// 7. TTLs: CROSSVERIFY_HOOK_MAX_AGE_MINUTES overrides both; otherwise mode defaults + config.
	var passTTL, humanTTL time.Duration
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		if n, convErr := strconv.Atoi(s); convErr == nil && n > 0 {
			d := time.Duration(n) * time.Minute
			passTTL = d
			humanTTL = d
		}
	}
	if passTTL == 0 {
		passMins := config.DefaultLegacyPassTTLMinutes
		if mode == config.GitPolicyModeProtected {
			passMins = config.DefaultProtectedPassTTLMinutes
		}
		if cfg != nil && cfg.GitPolicy.PassTTLMinutes > 0 {
			passMins = cfg.GitPolicy.PassTTLMinutes
		}
		humanMins := config.DefaultHumanApprovalTTLMinutes
		if cfg != nil && cfg.GitPolicy.HumanApprovalTTLMinutes > 0 {
			humanMins = cfg.GitPolicy.HumanApprovalTTLMinutes
		}
		passTTL = time.Duration(passMins) * time.Minute
		humanTTL = time.Duration(humanMins) * time.Minute
	}

	// 8. Non-protected force-push and delete toggles.
	gateForcePush := false
	gateDeletes := false
	if mode == config.GitPolicyModeStrict {
		gateForcePush = true
		gateDeletes = true
	} else if cfg != nil {
		gateForcePush = cfg.GitPolicy.GateNonProtectedForcePush
		gateDeletes = cfg.GitPolicy.GateNonProtectedDeletes
	}

	return EffectiveHookPolicy{
		Mode:                      mode,
		ProtectedBranches:         protectedBranches,
		ProtectedRefPatterns:      protectedRefPatterns,
		PassTTL:                   passTTL,
		HumanApprovalTTL:          humanTTL,
		GateNonProtectedForcePush: gateForcePush,
		GateNonProtectedDeletes:   gateDeletes,
		ConfigSource:              configSource,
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
