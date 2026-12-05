package config

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	GitPolicyModeLegacy    = "legacy"
	GitPolicyModeProtected = "protected"
	GitPolicyModeAdvisory  = "advisory"
	GitPolicyModeStrict    = "strict"
)

const (
	AutonomyModeAdvisory      = "advisory"
	AutonomyModeCollaborative = "collaborative"
	AutonomyModeAutonomous    = "autonomous"
)

const (
	DefaultLegacyPassTTLMinutes    = 60
	DefaultProtectedPassTTLMinutes = 480
	DefaultHumanApprovalTTLMinutes = 60
)

// GitPolicyConfig controls operator-level Git hook gating and protected ref rules.
// It is exclusively operator-configured in the global config and never loaded from
// repo-local .crossverify.yaml.
type GitPolicyConfig struct {
	Mode                      string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	ProtectedBranches         []string `yaml:"protected_branches,omitempty" json:"protected_branches,omitempty"`
	ProtectedRefPatterns      []string `yaml:"protected_ref_patterns,omitempty" json:"protected_ref_patterns,omitempty"`
	PassTTLMinutes            int      `yaml:"pass_ttl_minutes,omitempty" json:"pass_ttl_minutes,omitempty"`
	HumanApprovalTTLMinutes   int      `yaml:"human_approval_ttl_minutes,omitempty" json:"human_approval_ttl_minutes,omitempty"`
	GateNonProtectedForcePush bool     `yaml:"gate_non_protected_force_push,omitempty" json:"gate_non_protected_force_push,omitempty"`
	GateNonProtectedDeletes   bool     `yaml:"gate_non_protected_deletes,omitempty" json:"gate_non_protected_deletes,omitempty"`
}

// AutonomyConfig controls operator-level agent autonomy boundaries and execution guardrails.
// It is exclusively operator-configured in the global config and never loaded from
// repo-local .crossverify.yaml.
type AutonomyConfig struct {
	Mode                            string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	AllowWrites                     bool     `yaml:"allow_writes,omitempty" json:"allow_writes,omitempty"`
	AllowUnconfinedTestSubprocesses bool     `yaml:"allow_unconfined_test_subprocesses,omitempty" json:"allow_unconfined_test_subprocesses,omitempty"`
	ExecSandboxWrapper              []string `yaml:"exec_sandbox_wrapper,omitempty" json:"exec_sandbox_wrapper,omitempty"`
	RequireConfirmationFor          []string `yaml:"require_confirmation_for,omitempty" json:"require_confirmation_for,omitempty"`
}

// DefaultProtectedBranches returns a fresh slice of default protected branch names.
func DefaultProtectedBranches() []string {
	return []string{"main", "master"}
}

// DefaultFreshGitPolicy returns the recommended GitPolicyConfig for fresh installations
// (e.g., `crossverify init`).
func DefaultFreshGitPolicy() GitPolicyConfig {
	return GitPolicyConfig{
		Mode:                    GitPolicyModeProtected,
		ProtectedBranches:       DefaultProtectedBranches(),
		PassTTLMinutes:          DefaultProtectedPassTTLMinutes,
		HumanApprovalTTLMinutes: DefaultHumanApprovalTTLMinutes,
	}
}

// DefaultAutonomyConfig returns the default operator autonomy configuration.
func DefaultAutonomyConfig() AutonomyConfig {
	return AutonomyConfig{
		Mode:                            AutonomyModeCollaborative,
		AllowWrites:                     false,
		AllowUnconfinedTestSubprocesses: false,
		RequireConfirmationFor: []string{
			"destructive_ops",
			"irreversible_migrations",
			"major_architecture_changes",
			"external_publish_or_deploy",
			"outside_workspace",
		},
	}
}

// DefaultFreshConfig returns a DefaultConfig populated with DefaultFreshGitPolicy
// for fresh `crossverify init` installations.
func DefaultFreshConfig() *Config {
	cfg := DefaultConfig()
	cfg.GitPolicy = DefaultFreshGitPolicy()
	return cfg
}

// ValidateGitPolicyMode validates an optional git_policy.mode string ("" = unset).
func ValidateGitPolicyMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	switch v {
	case GitPolicyModeLegacy, GitPolicyModeProtected, GitPolicyModeAdvisory, GitPolicyModeStrict:
		return v, nil
	default:
		return "", fmt.Errorf("invalid git_policy.mode %q (allowed: %s, %s, %s, %s)",
			raw, GitPolicyModeLegacy, GitPolicyModeProtected, GitPolicyModeAdvisory, GitPolicyModeStrict)
	}
}

// ValidateAutonomyMode validates an optional autonomy.mode string ("" = unset).
func ValidateAutonomyMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	switch v {
	case AutonomyModeAdvisory, AutonomyModeCollaborative, AutonomyModeAutonomous:
		return v, nil
	default:
		return "", fmt.Errorf("invalid autonomy.mode %q (allowed: %s, %s, %s)",
			raw, AutonomyModeAdvisory, AutonomyModeCollaborative, AutonomyModeAutonomous)
	}
}

// ValidateGitPolicy validates all fields of a GitPolicyConfig without mutating it.
func ValidateGitPolicy(gp *GitPolicyConfig) error {
	if gp == nil {
		return nil
	}
	if _, err := ValidateGitPolicyMode(gp.Mode); err != nil {
		return err
	}
	if gp.PassTTLMinutes < 0 {
		return fmt.Errorf("git_policy.pass_ttl_minutes must be >= 0 (got %d)", gp.PassTTLMinutes)
	}
	if gp.HumanApprovalTTLMinutes < 0 {
		return fmt.Errorf("git_policy.human_approval_ttl_minutes must be >= 0 (got %d)", gp.HumanApprovalTTLMinutes)
	}
	for i, rawPat := range gp.ProtectedBranches {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			return fmt.Errorf("git_policy.protected_branches[%d]: pattern must not be empty", i)
		}
		if err := validatePathMatchPattern(pat); err != nil {
			return fmt.Errorf("git_policy.protected_branches[%d] (%q): invalid glob pattern: %w", i, rawPat, err)
		}
	}
	for i, rawPat := range gp.ProtectedRefPatterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			return fmt.Errorf("git_policy.protected_ref_patterns[%d]: pattern must not be empty", i)
		}
		if err := validatePathMatchPattern(pat); err != nil {
			return fmt.Errorf("git_policy.protected_ref_patterns[%d] (%q): invalid glob pattern: %w", i, rawPat, err)
		}
	}
	return nil
}

// ValidateAutonomy validates all fields of an AutonomyConfig without mutating it.
func ValidateAutonomy(ac *AutonomyConfig) error {
	if ac == nil {
		return nil
	}
	if _, err := ValidateAutonomyMode(ac.Mode); err != nil {
		return err
	}
	for i, arg := range ac.ExecSandboxWrapper {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("autonomy.exec_sandbox_wrapper[%d]: wrapper argv entry must not be empty", i)
		}
	}
	return nil
}

// OperatorConfigPath returns the absolute, OS-homed default operator config path
// without consulting CROSSVERIFY_CONFIG. It returns an error if the resolved path
// is not absolute.
func OperatorConfigPath() (string, error) {
	p := filepath.Join(DefaultConfigDir(), "config.yaml")
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("operator config path is not absolute: %q", p)
	}
	return filepath.Clean(p), nil
}

// MatchesProtectedBranch reports whether branch matches any protected branch pattern.
// When patterns is empty, DefaultProtectedBranches() is used. Literal patterns such as
// "main" and "master" match case-insensitively; glob patterns use path.Match syntax.
func MatchesProtectedBranch(branch string, patterns []string) bool {
	b := strings.TrimSpace(branch)
	if b == "" {
		return false
	}
	if len(patterns) == 0 {
		patterns = DefaultProtectedBranches()
	}
	for _, rawPat := range patterns {
		if matchProtectedPattern(rawPat, b) {
			return true
		}
	}
	return false
}

// MatchesProtectedRef reports whether remoteRef matches either a protected branch
// pattern (with a leading "refs/heads/" prefix stripped) or a full canonical ref
// pattern in refPatterns. When branchPatterns is empty, DefaultProtectedBranches()
// is used.
func MatchesProtectedRef(remoteRef string, branchPatterns, refPatterns []string) bool {
	ref := strings.TrimSpace(remoteRef)
	if ref == "" {
		return false
	}
	if strings.HasPrefix(ref, "refs/heads/") {
		branch := strings.TrimPrefix(ref, "refs/heads/")
		if MatchesProtectedBranch(branch, branchPatterns) {
			return true
		}
	} else if !strings.HasPrefix(ref, "refs/") {
		if MatchesProtectedBranch(ref, branchPatterns) {
			return true
		}
	}
	for _, rawPat := range refPatterns {
		if matchProtectedPattern(rawPat, ref) {
			return true
		}
	}
	return false
}

func matchProtectedPattern(rawPat, value string) bool {
	pat := strings.TrimSpace(rawPat)
	if pat == "" {
		return false
	}
	if !strings.ContainsAny(pat, "*?[\\") {
		return strings.EqualFold(pat, value)
	}
	ok, err := path.Match(pat, value)
	return err == nil && ok
}

// validatePathMatchPattern validates the full path.Match grammar so malformed
// escapes or character classes after literal prefixes are caught reliably.
func validatePathMatchPattern(pat string) error {
	if _, err := path.Match(pat, ""); err != nil {
		return err
	}
	s := pat
	for len(s) > 0 {
		switch s[0] {
		case '\\':
			s = s[1:]
			if len(s) == 0 {
				return path.ErrBadPattern
			}
			_, n := utf8.DecodeRuneInString(s)
			s = s[n:]
		case '[':
			s = s[1:]
			if len(s) > 0 && s[0] == '^' {
				s = s[1:]
			}
			nrange := 0
			closed := false
			for len(s) > 0 {
				if s[0] == ']' && nrange > 0 {
					s = s[1:]
					closed = true
					break
				}
				var err error
				s, err = consumeCharClassElem(s)
				if err != nil {
					return err
				}
				if len(s) > 0 && s[0] == '-' {
					s = s[1:]
					s, err = consumeCharClassElem(s)
					if err != nil {
						return err
					}
				}
				nrange++
			}
			if !closed {
				return path.ErrBadPattern
			}
		default:
			_, n := utf8.DecodeRuneInString(s)
			s = s[n:]
		}
	}
	return nil
}

func consumeCharClassElem(s string) (string, error) {
	if len(s) == 0 || s[0] == '-' || s[0] == ']' {
		return "", path.ErrBadPattern
	}
	if s[0] == '\\' {
		s = s[1:]
		if len(s) == 0 {
			return "", path.ErrBadPattern
		}
	}
	r, n := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && n == 1 {
		return "", path.ErrBadPattern
	}
	return s[n:], nil
}
