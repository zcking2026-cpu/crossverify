package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"crossverify/internal/types"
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
	WorkingModeReadOnly      = "read-only"
	WorkingModeCollaborative = "collaborative"
	WorkingModeAutonomous    = "autonomous"
)

const (
	DefaultLegacyPassTTLMinutes    = 60
	DefaultProtectedPassTTLMinutes = 480
	DefaultHumanApprovalTTLMinutes = 60

	DefaultObjectiveGrantTTLMinutes = 240
	MinObjectiveGrantTTLMinutes     = 5
	MaxObjectiveGrantTTLMinutes     = 1440

	DefaultAutoReviewDebounceSeconds         = 15
	MaxAutoReviewDebounceSeconds             = 300
	DefaultAutoReviewMinChangedLines         = 10
	MaxAutoReviewMinChangedLines             = 10000
	DefaultAutoReviewMaxReviewers            = 2
	MaxAutoReviewMaxReviewers                = 2
	DefaultAutoReviewMaxDiffBytes            = 49152
	MinAutoReviewMaxDiffBytes                = 4096
	MaxAutoReviewMaxDiffBytes                = 131072
	DefaultAutoReviewMaxBudgetUSDPerReview   = 0.15
	MaxAutoReviewMaxBudgetUSDPerReview       = 10.0
	DefaultAutoReviewHookWaitSeconds         = 8
	MaxAutoReviewHookWaitSeconds             = 30
	DefaultAutoReviewMaxConcurrentWorkspaces = 3
	MaxAutoReviewMaxConcurrentWorkspaces     = 8
)

// IntPtr returns a newly allocated pointer to v for tri-state integer YAML config fields.
func IntPtr(v int) *int {
	return &v
}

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
	AutoCommitFeatureBranches bool     `yaml:"auto_commit_feature_branches,omitempty" json:"auto_commit_feature_branches,omitempty"`
	AutoPushFeatureBranches   bool     `yaml:"auto_push_feature_branches,omitempty" json:"auto_push_feature_branches,omitempty"`
	AllowedRemoteNames        []string `yaml:"allowed_remote_names,omitempty" json:"allowed_remote_names,omitempty"`
	AllowedBranchPatterns     []string `yaml:"allowed_branch_patterns,omitempty" json:"allowed_branch_patterns,omitempty"`
}

// WorkspaceWriteGrant authorizes scoped task writes for a single canonical workspace.
// It is exclusively operator-configured under autonomy.authorized_workspaces.
type WorkspaceWriteGrant struct {
	WorkspacePath     string   `yaml:"workspace_path" json:"workspace_path"`
	WorkspaceHash     string   `yaml:"workspace_hash,omitempty" json:"workspace_hash,omitempty"`
	GrantedAt         string   `yaml:"granted_at,omitempty" json:"granted_at,omitempty"`
	AllowedScopePaths []string `yaml:"allowed_scope_paths,omitempty" json:"allowed_scope_paths,omitempty"`
	Note              string   `yaml:"note,omitempty" json:"note,omitempty"`
}

// WorkspaceWriteAuth reports effective write authorization resolved for a canonical workspace.
type WorkspaceWriteAuth struct {
	Authorized bool     `json:"authorized"`
	Source     string   `json:"source"` // global_allow_writes | workspace_grant | denied
	ScopePaths []string `json:"scope_paths,omitempty"`
}

// AutonomyConfig controls operator-level agent autonomy boundaries and execution guardrails.
// It is exclusively operator-configured in the global config and never loaded from
// repo-local .crossverify.yaml.
type AutonomyConfig struct {
	Mode                            string                `yaml:"mode,omitempty" json:"mode,omitempty"`
	AllowWrites                     bool                  `yaml:"allow_writes,omitempty" json:"allow_writes,omitempty"`
	RequireTaskApproval             *bool                 `yaml:"require_task_approval,omitempty" json:"require_task_approval,omitempty"`
	AllowUnconfinedTestSubprocesses bool                  `yaml:"allow_unconfined_test_subprocesses,omitempty" json:"allow_unconfined_test_subprocesses,omitempty"`
	ExecSandboxWrapper              []string              `yaml:"exec_sandbox_wrapper,omitempty" json:"exec_sandbox_wrapper,omitempty"`
	RequireConfirmationFor          []string              `yaml:"require_confirmation_for,omitempty" json:"require_confirmation_for,omitempty"`
	RestrictedPaths                 []string              `yaml:"restricted_paths,omitempty" json:"restricted_paths,omitempty"`
	AuthorizedWorkspaces            []WorkspaceWriteGrant `yaml:"authorized_workspaces,omitempty" json:"authorized_workspaces,omitempty"`
	TrustedHookHosts                []string              `yaml:"trusted_hook_hosts,omitempty" json:"trusted_hook_hosts,omitempty"`
	TrustedHookAuthSHA256           string                `yaml:"trusted_hook_auth_sha256,omitempty" json:"trusted_hook_auth_sha256,omitempty"`
	ObjectiveGrantTTLMinutes        int                   `yaml:"objective_grant_ttl_minutes,omitempty" json:"objective_grant_ttl_minutes,omitempty"`
}

// AutoReviewConfig controls operator-level automatic local multi-model review on native host
// lifecycle boundaries. It is exclusively operator-configured in the global config and never
// loaded from repo-local .crossverify.yaml.
type AutoReviewConfig struct {
	Enabled                 *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	DebounceSeconds         *int     `yaml:"debounce_seconds,omitempty" json:"debounce_seconds,omitempty"`
	MinChangedLines         int      `yaml:"min_changed_lines,omitempty" json:"min_changed_lines,omitempty"`
	MaxReviewers            int      `yaml:"max_reviewers,omitempty" json:"max_reviewers,omitempty"`
	MaxDiffBytes            int      `yaml:"max_diff_bytes,omitempty" json:"max_diff_bytes,omitempty"`
	MaxBudgetUSDPerReview   float64  `yaml:"max_budget_usd_per_review,omitempty" json:"max_budget_usd_per_review,omitempty"`
	HookWaitSeconds         *int     `yaml:"hook_wait_seconds,omitempty" json:"hook_wait_seconds,omitempty"`
	ExcludeGlobs            []string `yaml:"exclude_globs,omitempty" json:"exclude_globs,omitempty"`
	MaxConcurrentWorkspaces int      `yaml:"max_concurrent_workspaces,omitempty" json:"max_concurrent_workspaces,omitempty"`
}

var allowedGitPolicyYAMLKeys = map[string]struct{}{
	"mode":                          {},
	"protected_branches":            {},
	"protected_ref_patterns":        {},
	"pass_ttl_minutes":              {},
	"human_approval_ttl_minutes":    {},
	"gate_non_protected_force_push": {},
	"gate_non_protected_deletes":    {},
	"auto_commit_feature_branches":  {},
	"auto_push_feature_branches":    {},
	"allowed_remote_names":          {},
	"allowed_branch_patterns":       {},
}

var allowedWorkspaceWriteGrantYAMLKeys = map[string]struct{}{
	"workspace_path":      {},
	"workspace_hash":      {},
	"granted_at":          {},
	"allowed_scope_paths": {},
	"note":                {},
}

var allowedAutonomyYAMLKeys = map[string]struct{}{
	"mode":                               {},
	"allow_writes":                       {},
	"require_task_approval":              {},
	"allow_unconfined_test_subprocesses": {},
	"exec_sandbox_wrapper":               {},
	"require_confirmation_for":           {},
	"restricted_paths":                   {},
	"authorized_workspaces":              {},
	"trusted_hook_hosts":                 {},
	"trusted_hook_auth_sha256":           {},
	"objective_grant_ttl_minutes":        {},
}

var allowedAutoReviewYAMLKeys = map[string]struct{}{
	"enabled":                   {},
	"debounce_seconds":          {},
	"min_changed_lines":         {},
	"max_reviewers":             {},
	"max_diff_bytes":            {},
	"max_budget_usd_per_review": {},
	"hook_wait_seconds":         {},
	"exclude_globs":             {},
	"max_concurrent_workspaces": {},
}

// UnmarshalYAML strictly validates YAML mapping keys for GitPolicyConfig so
// misspelled or unknown operator policy keys fail closed instead of silently
// falling back to defaults.
func (g *GitPolicyConfig) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*g = GitPolicyConfig{}
		return nil
	}
	if err := validateStrictYAMLMapping("git_policy", value, allowedGitPolicyYAMLKeys, map[*yaml.Node]bool{}); err != nil {
		return err
	}
	type rawGitPolicyConfig GitPolicyConfig
	var raw rawGitPolicyConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*g = GitPolicyConfig(raw)
	return nil
}

// UnmarshalYAML strictly validates YAML mapping keys for WorkspaceWriteGrant so
// misspelled or unknown workspace write grant keys fail closed.
func (g *WorkspaceWriteGrant) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*g = WorkspaceWriteGrant{}
		return nil
	}
	if err := validateStrictYAMLMapping("autonomy.authorized_workspaces", value, allowedWorkspaceWriteGrantYAMLKeys, map[*yaml.Node]bool{}); err != nil {
		return err
	}
	type rawWorkspaceWriteGrant WorkspaceWriteGrant
	var raw rawWorkspaceWriteGrant
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*g = WorkspaceWriteGrant(raw)
	return nil
}

// UnmarshalYAML strictly validates YAML mapping keys for AutonomyConfig so
// misspelled or unknown operator policy keys fail closed instead of being
// silently ignored.
func (a *AutonomyConfig) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*a = AutonomyConfig{}
		return nil
	}
	if err := validateStrictYAMLMapping("autonomy", value, allowedAutonomyYAMLKeys, map[*yaml.Node]bool{}); err != nil {
		return err
	}
	type rawAutonomyConfig AutonomyConfig
	var raw rawAutonomyConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*a = AutonomyConfig(raw)
	return nil
}

// UnmarshalYAML strictly validates YAML mapping keys for AutoReviewConfig so
// misspelled or unknown operator auto_review keys fail closed.
func (a *AutoReviewConfig) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*a = AutoReviewConfig{}
		return nil
	}
	if err := validateStrictYAMLMapping("auto_review", value, allowedAutoReviewYAMLKeys, map[*yaml.Node]bool{}); err != nil {
		return err
	}
	type rawAutoReviewConfig AutoReviewConfig
	var raw rawAutoReviewConfig
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*a = AutoReviewConfig(raw)
	return nil
}

func dereferenceYAMLAlias(node *yaml.Node) (*yaml.Node, error) {
	seen := map[*yaml.Node]bool{}
	for node != nil && node.Kind == yaml.AliasNode {
		if seen[node] {
			return nil, fmt.Errorf("cyclic YAML alias")
		}
		seen[node] = true
		node = node.Alias
	}
	return node, nil
}

func validateStrictYAMLMapping(section string, value *yaml.Node, allowed map[string]struct{}, active map[*yaml.Node]bool) error {
	var err error
	value, err = dereferenceYAMLAlias(value)
	if err != nil {
		return fmt.Errorf("%s: %w", section, err)
	}
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		return nil
	}
	if active[value] {
		return fmt.Errorf("%s: cyclic YAML alias", section)
	}
	active[value] = true
	defer delete(active, value)

	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: expected a YAML mapping", section)
	}
	if len(value.Content)%2 != 0 {
		return fmt.Errorf("%s: malformed YAML mapping", section)
	}
	for i := 0; i < len(value.Content); i += 2 {
		keyNode, err := dereferenceYAMLAlias(value.Content[i])
		if err != nil {
			return fmt.Errorf("%s: %w", section, err)
		}
		valNode := value.Content[i+1]
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode {
			return fmt.Errorf("%s: non-scalar YAML mapping key is not allowed", section)
		}
		if keyNode.Tag == "!!merge" {
			if err := validateMergedYAMLNode(section, valNode, allowed, active); err != nil {
				return err
			}
			continue
		}
		if _, ok := allowed[keyNode.Value]; !ok {
			return fmt.Errorf("%s: unknown configuration key %q", section, keyNode.Value)
		}
	}
	return nil
}

func validateMergedYAMLNode(section string, node *yaml.Node, allowed map[string]struct{}, active map[*yaml.Node]bool) error {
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
		return validateStrictYAMLMapping(section, node, allowed, active)
	case yaml.SequenceNode:
		if active[node] {
			return fmt.Errorf("%s: cyclic YAML alias", section)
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
			if err := validateStrictYAMLMapping(section, elem, allowed, active); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("%s: YAML merge key must reference a mapping or sequence of mappings", section)
	}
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

// EffectiveObjectiveGrantTTLMinutes returns the configured objective grant TTL in minutes,
// defaulting to 240 minutes (4 hours) when unset.
func (a AutonomyConfig) EffectiveObjectiveGrantTTLMinutes() int {
	if a.ObjectiveGrantTTLMinutes <= 0 {
		return DefaultObjectiveGrantTTLMinutes
	}
	return a.ObjectiveGrantTTLMinutes
}

// DefaultAutoReviewConfig returns the default auto_review configuration values.
// Enabled remains nil (effective false) for legacy backward compatibility unless explicitly enabled.
func DefaultAutoReviewConfig() AutoReviewConfig {
	return AutoReviewConfig{
		DebounceSeconds:         IntPtr(DefaultAutoReviewDebounceSeconds),
		MinChangedLines:         DefaultAutoReviewMinChangedLines,
		MaxReviewers:            DefaultAutoReviewMaxReviewers,
		MaxDiffBytes:            DefaultAutoReviewMaxDiffBytes,
		MaxBudgetUSDPerReview:   DefaultAutoReviewMaxBudgetUSDPerReview,
		HookWaitSeconds:         IntPtr(DefaultAutoReviewHookWaitSeconds),
		MaxConcurrentWorkspaces: DefaultAutoReviewMaxConcurrentWorkspaces,
	}
}

// EffectiveAutoReviewEnabled returns true only when auto_review.enabled is explicitly set to true,
// preserving legacy backward compatibility when omitted (nil).
func (a AutoReviewConfig) EffectiveAutoReviewEnabled() bool {
	return a.Enabled != nil && *a.Enabled
}

// EffectiveDebounceSeconds returns the configured debounce duration in seconds (respecting explicit 0)
// or the default (15s) when omitted.
func (a AutoReviewConfig) EffectiveDebounceSeconds() int {
	if a.DebounceSeconds == nil {
		return DefaultAutoReviewDebounceSeconds
	}
	return *a.DebounceSeconds
}

// EffectiveHookWaitSeconds returns the configured hook inline wait duration in seconds (respecting
// explicit 0) or the default (8s) when omitted.
func (a AutoReviewConfig) EffectiveHookWaitSeconds() int {
	if a.HookWaitSeconds == nil {
		return DefaultAutoReviewHookWaitSeconds
	}
	return *a.HookWaitSeconds
}

// ResolveAutoReviewConfig fills positive defaults for unset fields while preserving explicit
// pointer overrides (including Enabled=*false, DebounceSeconds=*0, and HookWaitSeconds=*0).
func (a AutoReviewConfig) ResolveAutoReviewConfig() AutoReviewConfig {
	out := a
	if a.Enabled != nil {
		out.Enabled = BoolPtr(*a.Enabled)
	}
	if a.DebounceSeconds != nil {
		out.DebounceSeconds = IntPtr(*a.DebounceSeconds)
	} else {
		out.DebounceSeconds = IntPtr(DefaultAutoReviewDebounceSeconds)
	}
	if out.MinChangedLines <= 0 {
		out.MinChangedLines = DefaultAutoReviewMinChangedLines
	}
	if out.MaxReviewers <= 0 {
		out.MaxReviewers = DefaultAutoReviewMaxReviewers
	}
	if out.MaxDiffBytes <= 0 {
		out.MaxDiffBytes = DefaultAutoReviewMaxDiffBytes
	}
	if out.MaxBudgetUSDPerReview <= 0 {
		out.MaxBudgetUSDPerReview = DefaultAutoReviewMaxBudgetUSDPerReview
	}
	if a.HookWaitSeconds != nil {
		out.HookWaitSeconds = IntPtr(*a.HookWaitSeconds)
	} else {
		out.HookWaitSeconds = IntPtr(DefaultAutoReviewHookWaitSeconds)
	}
	if out.MaxConcurrentWorkspaces <= 0 {
		out.MaxConcurrentWorkspaces = DefaultAutoReviewMaxConcurrentWorkspaces
	}
	out.ExcludeGlobs = cloneStringSlice(a.ExcludeGlobs)
	return out
}

// DefaultFreshConfig returns a DefaultConfig populated with DefaultFreshGitPolicy
// and fresh-install adaptive project reasoning defaults for `crossverify init`.
func DefaultFreshConfig() *Config {
	cfg := DefaultConfig()
	cfg.GitPolicy = DefaultFreshGitPolicy()
	cfg.Defaults.AdaptiveProjectReasoning = BoolPtr(true)
	cfg.Defaults.ProjectReasoningBudgetUSD = DefaultFreshProjectReasoningBudgetUSD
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

// NormalizeWorkingMode maps user-friendly working mode names onto canonical autonomy.mode values:
//   - "read-only" (or "advisory") -> "advisory" (Read-only)
//   - "collaborative" (or "collaborative-dev") -> "collaborative" (Collaborative Development)
//   - "autonomous" (or "autonomous-dev") -> "autonomous" (Autonomous Development)
func NormalizeWorkingMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	switch v {
	case WorkingModeReadOnly, "readonly", "read_only", AutonomyModeAdvisory:
		return AutonomyModeAdvisory, nil
	case WorkingModeCollaborative, "collaborative-dev", "collaborative_dev", "collaborative-development", "collaborative_development":
		return AutonomyModeCollaborative, nil
	case WorkingModeAutonomous, "autonomous-dev", "autonomous_dev", "autonomous-development", "autonomous_development":
		return AutonomyModeAutonomous, nil
	default:
		return "", fmt.Errorf("invalid working mode %q (allowed: %s, %s, %s)",
			raw, WorkingModeReadOnly, WorkingModeCollaborative, WorkingModeAutonomous)
	}
}

// WorkingModeDisplayName returns a clear human-readable name for the active working mode.
func WorkingModeDisplayName(ac AutonomyConfig) string {
	mode := strings.ToLower(strings.TrimSpace(ac.Mode))
	if mode == "" {
		mode = AutonomyModeCollaborative
	}
	switch mode {
	case AutonomyModeAdvisory:
		return "Read-only"
	case AutonomyModeCollaborative:
		if ac.AllowWrites {
			return "Collaborative Development (writes enabled)"
		}
		return "Collaborative Development (read-only until allow_writes=true)"
	case AutonomyModeAutonomous:
		if ac.AllowWrites {
			return "Autonomous Development (writes enabled)"
		}
		return "Autonomous Development (read-only until allow_writes=true)"
	default:
		return mode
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
	for i, rawRemote := range gp.AllowedRemoteNames {
		remote := strings.TrimSpace(rawRemote)
		if remote == "" {
			return fmt.Errorf("git_policy.allowed_remote_names[%d]: remote name must not be empty", i)
		}
		if strings.ContainsAny(remote, " \t\r\n/\\") || strings.Contains(remote, "..") || strings.HasPrefix(remote, "-") {
			return fmt.Errorf("git_policy.allowed_remote_names[%d] (%q): invalid Git remote name", i, rawRemote)
		}
	}
	protectedChecks := make([]string, 0, len(DefaultProtectedBranches())+len(gp.ProtectedBranches))
	protectedChecks = append(protectedChecks, DefaultProtectedBranches()...)
	for _, pb := range gp.ProtectedBranches {
		if trimmed := strings.TrimSpace(pb); trimmed != "" {
			protectedChecks = append(protectedChecks, trimmed)
		}
	}
	for i, rawPat := range gp.AllowedBranchPatterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			return fmt.Errorf("git_policy.allowed_branch_patterns[%d]: pattern must not be empty", i)
		}
		if err := validatePathMatchPattern(pat); err != nil {
			return fmt.Errorf("git_policy.allowed_branch_patterns[%d] (%q): invalid glob pattern: %w", i, rawPat, err)
		}
		if isCatchAllBranchPattern(pat) {
			return fmt.Errorf("git_policy.allowed_branch_patterns[%d] (%q): catch-all wildcard pattern is not allowed", i, rawPat)
		}
		for _, pb := range protectedChecks {
			if MatchesProtectedBranch(pat, []string{pb}) ||
				MatchesAllowedBranchPatterns(pb, []string{pat}) ||
				MatchesAllowedBranchPatterns(strings.ToLower(pb), []string{strings.ToLower(pat)}) {
				return fmt.Errorf("git_policy.allowed_branch_patterns[%d] (%q): must not name or match protected branch %q", i, rawPat, pb)
			}
			// If a protected branch itself is a glob (e.g. "release/*"), also test a concrete sample
			// so overlapping patterns like "release/**" or "rel*" are rejected fail-closed.
			if strings.ContainsAny(pb, "*?") {
				sample := strings.ReplaceAll(strings.ReplaceAll(pb, "*", "x"), "?", "x")
				if MatchesAllowedBranchPatterns(sample, []string{pat}) ||
					MatchesAllowedBranchPatterns(strings.ToLower(sample), []string{strings.ToLower(pat)}) {
					return fmt.Errorf("git_policy.allowed_branch_patterns[%d] (%q): overlaps protected branch pattern %q", i, rawPat, pb)
				}
			}
		}
		if MatchesProtectedRef(pat, protectedChecks, gp.ProtectedRefPatterns) ||
			MatchesProtectedRef("refs/heads/"+pat, protectedChecks, gp.ProtectedRefPatterns) {
			return fmt.Errorf("git_policy.allowed_branch_patterns[%d] (%q): matches protected ref policy", i, rawPat)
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
	for i, rawPat := range ac.RestrictedPaths {
		if err := validateRelativeGlobPattern(rawPat); err != nil {
			return fmt.Errorf("autonomy.restricted_paths[%d] (%q): %w", i, rawPat, err)
		}
	}
	for i, grant := range ac.AuthorizedWorkspaces {
		wsPath := strings.TrimSpace(grant.WorkspacePath)
		wsHash := strings.TrimSpace(grant.WorkspaceHash)
		if wsPath == "" && wsHash == "" {
			return fmt.Errorf("autonomy.authorized_workspaces[%d]: workspace_path or workspace_hash is required", i)
		}
		if wsHash != "" && !isValidSHA256Hex(wsHash) {
			return fmt.Errorf("autonomy.authorized_workspaces[%d]: workspace_hash must be a 64-character hex SHA-256 digest", i)
		}
		for j, rawScope := range grant.AllowedScopePaths {
			if err := validateRelativeGlobPattern(rawScope); err != nil {
				return fmt.Errorf("autonomy.authorized_workspaces[%d].allowed_scope_paths[%d] (%q): %w", i, j, rawScope, err)
			}
		}
	}
	for i, rawHost := range ac.TrustedHookHosts {
		host := strings.ToLower(strings.TrimSpace(rawHost))
		switch host {
		case "antigravity", "claude", "codex":
		default:
			return fmt.Errorf("autonomy.trusted_hook_hosts[%d] (%q): allowed values are antigravity, claude, codex", i, rawHost)
		}
	}
	if authHash := strings.TrimSpace(ac.TrustedHookAuthSHA256); authHash != "" && !isValidSHA256Hex(authHash) {
		return fmt.Errorf("autonomy.trusted_hook_auth_sha256: must be a 64-character hex SHA-256 digest")
	}
	if ac.ObjectiveGrantTTLMinutes != 0 && (ac.ObjectiveGrantTTLMinutes < MinObjectiveGrantTTLMinutes || ac.ObjectiveGrantTTLMinutes > MaxObjectiveGrantTTLMinutes) {
		return fmt.Errorf("autonomy.objective_grant_ttl_minutes (%d): must be in [%d, %d]", ac.ObjectiveGrantTTLMinutes, MinObjectiveGrantTTLMinutes, MaxObjectiveGrantTTLMinutes)
	}
	return nil
}

// ValidateAutoReview validates all fields of an AutoReviewConfig without mutating it.
func ValidateAutoReview(ar *AutoReviewConfig) error {
	if ar == nil {
		return nil
	}
	if ar.DebounceSeconds != nil && (*ar.DebounceSeconds < 0 || *ar.DebounceSeconds > MaxAutoReviewDebounceSeconds) {
		return fmt.Errorf("auto_review.debounce_seconds (%d): must be in [0, %d]", *ar.DebounceSeconds, MaxAutoReviewDebounceSeconds)
	}
	if ar.MinChangedLines != 0 && (ar.MinChangedLines < 1 || ar.MinChangedLines > MaxAutoReviewMinChangedLines) {
		return fmt.Errorf("auto_review.min_changed_lines (%d): must be in [1, %d]", ar.MinChangedLines, MaxAutoReviewMinChangedLines)
	}
	if ar.MaxReviewers != 0 && (ar.MaxReviewers < 1 || ar.MaxReviewers > MaxAutoReviewMaxReviewers) {
		return fmt.Errorf("auto_review.max_reviewers (%d): must be in [1, %d]", ar.MaxReviewers, MaxAutoReviewMaxReviewers)
	}
	if ar.MaxDiffBytes != 0 && (ar.MaxDiffBytes < MinAutoReviewMaxDiffBytes || ar.MaxDiffBytes > MaxAutoReviewMaxDiffBytes) {
		return fmt.Errorf("auto_review.max_diff_bytes (%d): must be in [%d, %d]", ar.MaxDiffBytes, MinAutoReviewMaxDiffBytes, MaxAutoReviewMaxDiffBytes)
	}
	if math.IsNaN(ar.MaxBudgetUSDPerReview) || math.IsInf(ar.MaxBudgetUSDPerReview, 0) ||
		ar.MaxBudgetUSDPerReview < 0 || ar.MaxBudgetUSDPerReview > MaxAutoReviewMaxBudgetUSDPerReview {
		return fmt.Errorf("auto_review.max_budget_usd_per_review (%v): must be finite and in [0, %.1f]", ar.MaxBudgetUSDPerReview, MaxAutoReviewMaxBudgetUSDPerReview)
	}
	if ar.HookWaitSeconds != nil && (*ar.HookWaitSeconds < 0 || *ar.HookWaitSeconds > MaxAutoReviewHookWaitSeconds) {
		return fmt.Errorf("auto_review.hook_wait_seconds (%d): must be in [0, %d]", *ar.HookWaitSeconds, MaxAutoReviewHookWaitSeconds)
	}
	if ar.MaxConcurrentWorkspaces != 0 && (ar.MaxConcurrentWorkspaces < 1 || ar.MaxConcurrentWorkspaces > MaxAutoReviewMaxConcurrentWorkspaces) {
		return fmt.Errorf("auto_review.max_concurrent_workspaces (%d): must be in [1, %d]", ar.MaxConcurrentWorkspaces, MaxAutoReviewMaxConcurrentWorkspaces)
	}
	for i, rawGlob := range ar.ExcludeGlobs {
		if err := validateRelativeGlobPattern(rawGlob); err != nil {
			return fmt.Errorf("auto_review.exclude_globs[%d] (%q): %w", i, rawGlob, err)
		}
	}
	return nil
}

func validateRelativeGlobPattern(rawPat string) error {
	pat := strings.TrimSpace(rawPat)
	if pat == "" {
		return errors.New("pattern must not be empty")
	}
	norm := strings.ReplaceAll(pat, "\\", "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return errors.New("must be a workspace-relative path or glob pattern")
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return errors.New("parent traversal '..' is not allowed")
		}
	}
	if err := validatePathMatchPattern(norm); err != nil {
		return fmt.Errorf("invalid glob pattern: %w", err)
	}
	return nil
}

func isValidSHA256Hex(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isCatchAllBranchPattern(pat string) bool {
	cleaned := strings.Trim(strings.TrimSpace(pat), "/")
	if cleaned == "" {
		return true
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg != "*" && seg != "**" {
			return false
		}
	}
	return true
}

func workspaceHashForAuth(workspacePath string) (string, bool) {
	trimmed := strings.TrimSpace(workspacePath)
	if trimmed == "" {
		return "", false
	}
	if _, hash, err := WorkspaceIdentity(trimmed); err == nil && hash != "" {
		return hash, true
	}
	norm, ok := normalizeProjectConfigKey(trimmed)
	if !ok || norm == "" {
		return "", false
	}
	hashKey := norm
	if runtime.GOOS == "windows" {
		hashKey = strings.ToLower(hashKey)
	}
	return types.SHA256Hex([]byte(hashKey)), true
}

// ResolveWorkspaceWriteAuthorization resolves whether writes are authorized for canonicalWorkspace
// under operator config cfg. Advisory mode always denies writes. Precedence:
//  1. Global autonomy.allow_writes=true -> Source "global_allow_writes"
//  2. Matching canonical workspace entry in autonomy.authorized_workspaces -> Source "workspace_grant" (with ScopePaths)
//  3. Otherwise -> Source "denied"
func ResolveWorkspaceWriteAuthorization(cfg *Config, canonicalWorkspace string) WorkspaceWriteAuth {
	if cfg == nil || strings.EqualFold(strings.TrimSpace(cfg.Autonomy.Mode), AutonomyModeAdvisory) {
		return WorkspaceWriteAuth{Authorized: false, Source: "denied"}
	}
	if cfg.Autonomy.AllowWrites {
		return WorkspaceWriteAuth{Authorized: true, Source: "global_allow_writes"}
	}
	wsHash, ok := workspaceHashForAuth(canonicalWorkspace)
	if !ok {
		return WorkspaceWriteAuth{Authorized: false, Source: "denied"}
	}
	for _, grant := range cfg.Autonomy.AuthorizedWorkspaces {
		trimmedHash := strings.ToLower(strings.TrimSpace(grant.WorkspaceHash))
		trimmedPath := strings.TrimSpace(grant.WorkspacePath)
		if trimmedHash == "" && trimmedPath == "" {
			continue
		}
		if trimmedHash != "" && trimmedHash != wsHash {
			continue
		}
		if trimmedPath != "" {
			grantHash, gOK := workspaceHashForAuth(trimmedPath)
			if trimmedHash == "" {
				if !gOK || grantHash != wsHash {
					continue
				}
			} else if gOK && grantHash != wsHash {
				// Fail closed if both workspace_path and workspace_hash are configured and disagree.
				continue
			}
		}
		var scopePaths []string
		for _, p := range grant.AllowedScopePaths {
			if tp := strings.TrimSpace(p); tp != "" {
				scopePaths = append(scopePaths, tp)
			}
		}
		return WorkspaceWriteAuth{
			Authorized: true,
			Source:     "workspace_grant",
			ScopePaths: scopePaths,
		}
	}
	return WorkspaceWriteAuth{Authorized: false, Source: "denied"}
}

// MatchAllowedScopePaths reports whether workspace-relative relPath is allowed by scopePaths.
// Any empty, ".", absolute, Windows-drive, or parent-traversal ("..") relPath is unconditionally
// rejected. When scopePaths is empty, any valid workspace-relative relPath is allowed.
func MatchAllowedScopePaths(relPath string, scopePaths []string) bool {
	raw := strings.TrimSpace(relPath)
	if raw == "" {
		return false
	}
	slashed := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(slashed, "/") || (len(slashed) >= 2 && slashed[1] == ':') {
		return false
	}
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return false
		}
	}
	normPath := strings.TrimPrefix(path.Clean(slashed), "./")
	if normPath == "" || normPath == "." || normPath == ".." || strings.HasPrefix(normPath, "../") {
		return false
	}
	if len(scopePaths) == 0 {
		return true
	}
	if runtime.GOOS == "windows" {
		normPath = strings.ToLower(normPath)
	}
	pathSegs := strings.Split(normPath, "/")
	for _, rawPat := range scopePaths {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		normPat := strings.ReplaceAll(pat, "\\", "/")
		if strings.HasPrefix(normPat, "/") || (len(normPat) >= 2 && normPat[1] == ':') {
			continue
		}
		hasTraversal := false
		for _, seg := range strings.Split(normPat, "/") {
			if seg == ".." {
				hasTraversal = true
				break
			}
		}
		if hasTraversal {
			continue
		}
		if runtime.GOOS == "windows" {
			normPat = strings.ToLower(normPat)
		}
		isDirPrefix := strings.HasSuffix(normPat, "/")
		normPat = strings.TrimPrefix(path.Clean(strings.TrimSuffix(normPat, "/")), "./")
		if normPat == "" || normPat == "." {
			continue
		}
		if isDirPrefix {
			patSegs := strings.Split(normPat, "/")
			if matchGlobSegments(patSegs, pathSegs) {
				return true
			}
			if patSegs[len(patSegs)-1] != "**" && matchGlobSegments(append(patSegs, "**"), pathSegs) {
				return true
			}
			continue
		}
		if !strings.ContainsAny(normPat, "*?[\\") {
			if normPath == normPat || strings.HasPrefix(normPath, normPat+"/") {
				return true
			}
			continue
		}
		if matchGlobSegments(strings.Split(normPat, "/"), pathSegs) {
			return true
		}
	}
	return false
}

// MatchesAllowedBranchPatterns reports whether branch matches any configured feature-branch
// allowlist pattern. Returns false when branch or patterns is empty (fail-closed).
func MatchesAllowedBranchPatterns(branch string, patterns []string) bool {
	b := strings.TrimSpace(branch)
	if b == "" || len(patterns) == 0 {
		return false
	}
	branchSegs := strings.Split(b, "/")
	for _, rawPat := range patterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		if !strings.ContainsAny(pat, "*?[\\") {
			if b == pat {
				return true
			}
			continue
		}
		if matchGlobSegments(strings.Split(pat, "/"), branchSegs) {
			return true
		}
	}
	return false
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

var (
	// ErrGitPolicyConflict indicates conflicting Git hook policy environment settings.
	ErrGitPolicyConflict = errors.New("CONFIG_CONFLICT")
	// ErrGitPolicyInvalid indicates invalid Git hook policy configuration or environment settings.
	ErrGitPolicyInvalid = errors.New("CONFIG_INVALID")
)

// EffectiveGitPolicy holds the resolved operator Git hook policy for a single evaluation.
type EffectiveGitPolicy struct {
	GitPolicyConfig
	PassTTL      time.Duration
	HumanTTL     time.Duration
	ConfigSource string
}

// ResolveEffectiveGitPolicy resolves operator Git policy from environment variables
// and the optional absolute operator config.yaml path, failing closed on conflicting
// or invalid settings. Mode precedence: non-conflicting env > operator config > protected default.
func ResolveEffectiveGitPolicy(policyConfigPath string) (EffectiveGitPolicy, error) {
	rawHookMode := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE"))
	strictEnv := strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"

	// 1. Check conflicting env settings FIRST.
	if rawHookMode != "" && !strings.EqualFold(rawHookMode, GitPolicyModeStrict) && strictEnv {
		return EffectiveGitPolicy{}, fmt.Errorf("%w: conflicting CROSSVERIFY_HOOK_MODE and CROSSVERIFY_STRICT_COMMIT_GATE=1; failing closed.", ErrGitPolicyConflict)
	}

	// 2. Validate CROSSVERIFY_HOOK_MODE if set.
	envMode, err := ValidateGitPolicyMode(rawHookMode)
	if err != nil {
		return EffectiveGitPolicy{}, fmt.Errorf("%w: invalid CROSSVERIFY_HOOK_MODE: %v; failing closed.", ErrGitPolicyInvalid, err)
	}
	if envMode == "" && strictEnv {
		envMode = GitPolicyModeStrict
	}

	// 3. Validate and load operator config if path is provided.
	var cfg *Config
	configSource := ""
	trimmedPath := strings.TrimSpace(policyConfigPath)
	if trimmedPath != "" {
		if !filepath.IsAbs(trimmedPath) {
			return EffectiveGitPolicy{}, fmt.Errorf("%w: operator policy config path %q must be absolute; failing closed.", ErrGitPolicyInvalid, trimmedPath)
		}
		rawCfg, loadErr := LoadRaw(trimmedPath)
		if loadErr != nil {
			if !errors.Is(loadErr, os.ErrNotExist) {
				return EffectiveGitPolicy{}, fmt.Errorf("%w: failed loading operator config %q: %v; failing closed.", ErrGitPolicyInvalid, trimmedPath, loadErr)
			}
		} else {
			resolvedCfg, _, resErr := rawCfg.Resolve()
			if resErr != nil {
				return EffectiveGitPolicy{}, fmt.Errorf("%w: invalid operator config %q: %v; failing closed.", ErrGitPolicyInvalid, trimmedPath, resErr)
			}
			cfg = resolvedCfg
			configSource = filepath.Clean(trimmedPath)
		}
	}

	// 4. Mode precedence: non-conflicting env > operator config.yaml > protected default.
	mode := GitPolicyModeProtected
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
		if verr := ValidateGitPolicy(&GitPolicyConfig{ProtectedBranches: parsed}); verr != nil {
			return EffectiveGitPolicy{}, fmt.Errorf("%w: invalid CROSSVERIFY_PROTECTED_BRANCHES: %v; failing closed.", ErrGitPolicyInvalid, verr)
		}
		protectedBranches = parsed
	} else if cfg != nil && len(cfg.GitPolicy.ProtectedBranches) > 0 {
		protectedBranches = append([]string(nil), cfg.GitPolicy.ProtectedBranches...)
	} else {
		protectedBranches = DefaultProtectedBranches()
	}

	// 6. ProtectedRefPatterns from operator config.
	var protectedRefPatterns []string
	if cfg != nil && len(cfg.GitPolicy.ProtectedRefPatterns) > 0 {
		protectedRefPatterns = append([]string(nil), cfg.GitPolicy.ProtectedRefPatterns...)
	}

	// 7. TTLs: CROSSVERIFY_HOOK_MAX_AGE_MINUTES overrides both; otherwise mode defaults + config.
	var passTTL, humanTTL time.Duration
	var passMins, humanMins int
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		if n, convErr := strconv.Atoi(s); convErr == nil && n > 0 {
			d := time.Duration(n) * time.Minute
			passTTL = d
			humanTTL = d
			passMins = n
			humanMins = n
		}
	}
	if passTTL == 0 {
		passMins = DefaultLegacyPassTTLMinutes
		if mode == GitPolicyModeProtected {
			passMins = DefaultProtectedPassTTLMinutes
		}
		if cfg != nil && cfg.GitPolicy.PassTTLMinutes > 0 {
			passMins = cfg.GitPolicy.PassTTLMinutes
		}
		humanMins = DefaultHumanApprovalTTLMinutes
		if cfg != nil && cfg.GitPolicy.HumanApprovalTTLMinutes > 0 {
			humanMins = cfg.GitPolicy.HumanApprovalTTLMinutes
		}
		passTTL = time.Duration(passMins) * time.Minute
		humanTTL = time.Duration(humanMins) * time.Minute
	}

	// 8. Non-protected force-push and delete toggles + optional feature-branch publication policy.
	gateForcePush := false
	gateDeletes := false
	if mode == GitPolicyModeStrict {
		gateForcePush = true
		gateDeletes = true
	} else if cfg != nil {
		gateForcePush = cfg.GitPolicy.GateNonProtectedForcePush
		gateDeletes = cfg.GitPolicy.GateNonProtectedDeletes
	}
	var autoCommitFeatureBranches, autoPushFeatureBranches bool
	var allowedRemoteNames, allowedBranchPatterns []string
	if cfg != nil {
		autoCommitFeatureBranches = cfg.GitPolicy.AutoCommitFeatureBranches
		autoPushFeatureBranches = cfg.GitPolicy.AutoPushFeatureBranches
		if len(cfg.GitPolicy.AllowedRemoteNames) > 0 {
			allowedRemoteNames = append([]string(nil), cfg.GitPolicy.AllowedRemoteNames...)
		}
		if len(cfg.GitPolicy.AllowedBranchPatterns) > 0 {
			allowedBranchPatterns = append([]string(nil), cfg.GitPolicy.AllowedBranchPatterns...)
		}
	}

	return EffectiveGitPolicy{
		GitPolicyConfig: GitPolicyConfig{
			Mode:                      mode,
			ProtectedBranches:         protectedBranches,
			ProtectedRefPatterns:      protectedRefPatterns,
			PassTTLMinutes:            passMins,
			HumanApprovalTTLMinutes:   humanMins,
			GateNonProtectedForcePush: gateForcePush,
			GateNonProtectedDeletes:   gateDeletes,
			AutoCommitFeatureBranches: autoCommitFeatureBranches,
			AutoPushFeatureBranches:   autoPushFeatureBranches,
			AllowedRemoteNames:        allowedRemoteNames,
			AllowedBranchPatterns:     allowedBranchPatterns,
		},
		PassTTL:      passTTL,
		HumanTTL:     humanTTL,
		ConfigSource: configSource,
	}, nil
}

// ExplainEffectiveGitPolicy resolves the effective operator Git hook policy (operator config.yaml
// + environment overrides, defaulting to protected when unconfigured) and returns a concise
// summary, or an explicit fail-closed/unavailable message when resolution fails.
func ExplainEffectiveGitPolicy() string {
	opPath, opErr := OperatorConfigPath()
	if opErr != nil {
		return fmt.Sprintf("unavailable (fail-closed resolving operator config path: %v)", opErr)
	}
	eff, err := ResolveEffectiveGitPolicy(opPath)
	if err != nil {
		return fmt.Sprintf("fail-closed (%v)", err)
	}
	return ExplainGitPolicy(eff.GitPolicyConfig)
}

// ExplainGitPolicy returns a concise, plain-English summary of what Git operations
// are unrestricted vs gated under gp.
func ExplainGitPolicy(gp GitPolicyConfig) string {
	mode := strings.ToLower(strings.TrimSpace(gp.Mode))
	if mode == "" {
		mode = GitPolicyModeProtected
	}
	branches := gp.ProtectedBranches
	if len(branches) == 0 {
		branches = DefaultProtectedBranches()
	}
	branchList := strings.Join(branches, ", ")
	var base string
	switch mode {
	case GitPolicyModeAdvisory:
		base = "advisory: Git commits, merges, and pushes are unrestricted; CrossVerify review is advisory only (agent self-approval remains blocked)."
	case GitPolicyModeProtected:
		base = fmt.Sprintf("protected (default): ordinary feature-branch commits, merges, and pushes proceed without approval; commits/merges/pushes targeting protected branches (%s) require a fresh PASS audit or operator approval.", branchList)
	case GitPolicyModeLegacy:
		base = fmt.Sprintf("legacy: feature-branch local commits are unrestricted; direct commits/merges on protected branches (%s) and all git pushes require a fresh PASS audit or operator approval.", branchList)
	case GitPolicyModeStrict:
		base = "strict: every local commit, merge, and push across all branches requires a fresh PASS audit or operator approval."
	default:
		base = fmt.Sprintf("%s: operator-configured Git policy (protected branches: %s).", mode, branchList)
	}
	if gp.AutoCommitFeatureBranches || gp.AutoPushFeatureBranches || len(gp.AllowedRemoteNames) > 0 || len(gp.AllowedBranchPatterns) > 0 {
		remotes := "none"
		if len(gp.AllowedRemoteNames) > 0 {
			remotes = strings.Join(gp.AllowedRemoteNames, ", ")
		}
		allowedBranches := "none"
		if len(gp.AllowedBranchPatterns) > 0 {
			allowedBranches = strings.Join(gp.AllowedBranchPatterns, ", ")
		}
		return fmt.Sprintf("%s Feature-branch publication: auto_commit=%t, auto_push=%t, allowed_remotes=[%s], allowed_branches=[%s].",
			base, gp.AutoCommitFeatureBranches, gp.AutoPushFeatureBranches, remotes, allowedBranches)
	}
	return base
}

// ExplainAutonomyPolicy returns a concise, plain-English summary of workspace write,
// local test execution, and confirmation boundaries under ac.
func ExplainAutonomyPolicy(ac AutonomyConfig) string {
	mode := strings.ToLower(strings.TrimSpace(ac.Mode))
	if mode == "" {
		mode = AutonomyModeCollaborative
	}
	displayName := WorkingModeDisplayName(ac)
	conseq := ac.RequireConfirmationFor
	if len(conseq) == 0 {
		conseq = DefaultAutonomyConfig().RequireConfirmationFor
	}
	conseqList := strings.Join(conseq, ", ")
	restrictedNote := ""
	if len(ac.RestrictedPaths) > 0 {
		restrictedNote = fmt.Sprintf("; restricted_paths=[%s] always require confirmation", strings.Join(ac.RestrictedPaths, ", "))
	}
	if mode == AutonomyModeAdvisory {
		return fmt.Sprintf("%s (mode=advisory): analysis, planning, and verification are allowed; workspace file writes and task promotions are disabled.", displayName)
	}
	if !ac.AllowWrites {
		return fmt.Sprintf("%s (mode=%s): planning and inspection are allowed; enable autonomy.allow_writes: true (or run `crossverify init --working-mode %s --allow-writes`) to run routine scoped source edits and confined local tests (confirmation reserved for: %s%s).", displayName, mode, mode, conseqList, restrictedNote)
	}
	preApproval := "off (routine scoped source edits and local tests proceed via isolated staging + SHA-256 integrity checks without repeated approvals)"
	if mode == AutonomyModeCollaborative && ac.RequireTaskApproval != nil && *ac.RequireTaskApproval {
		preApproval = "required (out-of-band `crossverify tasks approve` required before each task execution)"
	}
	return fmt.Sprintf("%s (mode=%s): task pre-approval=%s; patch-bound confirmation (`crossverify tasks confirm`) reserved for [%s]%s; sandbox isolation, rollback, and INV-4 (IMPLEMENTED != VERIFIED) remain active.", displayName, mode, preApproval, conseqList, restrictedNote)
}

// MatchRestrictedPath reports whether a workspace-relative path matches any operator-configured
// restricted_paths glob pattern. Supports trailing "/" directory prefixes, single-segment
// path.Match wildcards (*, ?, [...]), and recursive "**" directory wildcards.
func MatchRestrictedPath(relPath string, patterns []string) bool {
	normPath := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")), "./")
	if normPath == "" || normPath == "." || len(patterns) == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		normPath = strings.ToLower(normPath)
	}
	pathSegs := strings.Split(normPath, "/")
	for _, rawPat := range patterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		normPat := strings.ReplaceAll(pat, "\\", "/")
		if runtime.GOOS == "windows" {
			normPat = strings.ToLower(normPat)
		}
		isDirPrefix := strings.HasSuffix(normPat, "/")
		normPat = strings.TrimPrefix(path.Clean(strings.TrimSuffix(normPat, "/")), "./")
		if normPat == "" || normPat == "." {
			continue
		}
		if isDirPrefix {
			patSegs := strings.Split(normPat, "/")
			if matchGlobSegments(patSegs, pathSegs) {
				return true
			}
			if patSegs[len(patSegs)-1] != "**" && matchGlobSegments(append(patSegs, "**"), pathSegs) {
				return true
			}
			continue
		}
		if !strings.Contains(normPat, "/") {
			if ok, err := path.Match(normPat, path.Base(normPath)); err == nil && ok {
				return true
			}
		}
		if matchGlobSegments(strings.Split(normPat, "/"), pathSegs) {
			return true
		}
	}
	return false
}

func matchGlobSegments(patSegs, pathSegs []string) bool {
	if len(patSegs) == 0 {
		return len(pathSegs) == 0
	}
	if patSegs[0] == "**" {
		if matchGlobSegments(patSegs[1:], pathSegs) {
			return true
		}
		if len(pathSegs) > 0 {
			return matchGlobSegments(patSegs, pathSegs[1:])
		}
		return false
	}
	if len(pathSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], pathSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchGlobSegments(patSegs[1:], pathSegs[1:])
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
