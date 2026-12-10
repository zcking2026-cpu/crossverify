package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"crossverify/internal/types"
)

type MagpieConfig struct {
	BaseURL               string `yaml:"base_url"`
	APIKey                string `yaml:"api_key"`
	RequestTimeoutSeconds int    `yaml:"request_timeout_seconds"`
}

const (
	DefaultOptionSelectionMaxTurns        = 12
	DefaultSoftContextBytes               = 524288
	DefaultHardContextBytes               = 1048576
	MinOverrideMaxTurns                   = 4
	MaxOverrideMaxTurns                   = 40
	DefaultFreshProjectReasoningBudgetUSD = 0.25
)

type DefaultsConfig struct {
	WaitSeconds                    int                 `yaml:"wait_seconds"`
	MaxRounds                      int                 `yaml:"max_rounds"`
	MaxTurnsPerRound               int                 `yaml:"max_turns_per_round"`
	DesignMaxTurns                 int                 `yaml:"design_max_turns,omitempty"`
	OptionSelectionMaxTurns        int                 `yaml:"option_selection_max_turns,omitempty"`
	ReverifyMaxTurns               int                 `yaml:"reverify_max_turns,omitempty"`
	DesignReasoningEffort          string              `yaml:"design_reasoning_effort,omitempty"`
	OptionSelectionReasoningEffort string              `yaml:"option_selection_reasoning_effort,omitempty"`
	ReverifyReasoningEffort        string              `yaml:"reverify_reasoning_effort,omitempty"`
	SoftContextBytes               int                 `yaml:"soft_context_bytes,omitempty"`
	HardContextBytes               int                 `yaml:"hard_context_bytes,omitempty"`
	ReviewerCount                  int                 `yaml:"reviewer_count"`
	ReverifyScope                  types.ReverifyScope `yaml:"reverify_scope"`
	AllowSameFamily                bool                `yaml:"allow_same_family"`
	AdaptiveProjectReasoning       *bool               `yaml:"adaptive_project_reasoning,omitempty"`
	ProjectReasoningBudgetUSD      float64             `yaml:"project_reasoning_budget_usd,omitempty"`
	DeepImproveDefault             bool                `yaml:"deep_improve_default,omitempty" json:"deep_improve_default,omitempty"`
	HumanEvalOperatorStateDir      string              `yaml:"human_eval_operator_state_dir,omitempty" json:"human_eval_operator_state_dir,omitempty"`
}

// BoolPtr returns a newly allocated pointer to v for tri-state YAML config fields.
func BoolPtr(v bool) *bool {
	return &v
}

// EffectiveAdaptiveProjectReasoning returns true only when adaptive_project_reasoning
// is explicitly configured to true, preserving $0 static-first defaults when omitted (nil).
func (d DefaultsConfig) EffectiveAdaptiveProjectReasoning() bool {
	return d.AdaptiveProjectReasoning != nil && *d.AdaptiveProjectReasoning
}

// ValidateReasoningEffort validates an optional reasoning_effort string ("" = inherit).
func ValidateReasoningEffort(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	switch v {
	case "low", "medium", "high", "xhigh", "none":
		return v, nil
	default:
		return "", fmt.Errorf("invalid reasoning_effort %q (allowed: low, medium, high, xhigh, none)", raw)
	}
}

// ValidateOverrideMaxTurns validates an optional new max_turns override (0 = inherit).
func ValidateOverrideMaxTurns(n int) error {
	if n == 0 {
		return nil
	}
	if n < 0 {
		return fmt.Errorf("invalid max_turns %d: must be >= 0 (0 inherits default)", n)
	}
	if n < MinOverrideMaxTurns || n > MaxOverrideMaxTurns {
		return fmt.Errorf("invalid max_turns %d: explicit override must be in [%d, %d]", n, MinOverrideMaxTurns, MaxOverrideMaxTurns)
	}
	return nil
}

type ProjectConfig struct {
	VerifyCommands    map[string]types.VerifyCommand `yaml:"verify_commands,omitempty"`
	TrustedRepoSHA256 string                         `yaml:"trusted_sha256,omitempty"`
	DenyGlobs         []string                       `yaml:"deny_globs,omitempty"`
	EgressPolicy      *EgressPolicy                  `yaml:"egress_policy,omitempty"`
}

type RepoConfig struct {
	VerifyCommands map[string]types.VerifyCommand `yaml:"verify_commands,omitempty"`
	DenyGlobs      []string                       `yaml:"deny_globs,omitempty"`
}

// RawConfig represents the exact on-disk YAML configuration with ${ENV_VAR}
// placeholders preserved verbatim. Save accepts ONLY *RawConfig so resolved
// runtime credentials can never be serialized back to disk (INV-9).
type RawConfig struct {
	Magpie     MagpieConfig              `yaml:"magpie"`
	Providers  map[string]ProviderConfig `yaml:"providers,omitempty"`
	Defaults   DefaultsConfig            `yaml:"defaults"`
	GitPolicy  GitPolicyConfig           `yaml:"git_policy,omitempty"`
	Autonomy   AutonomyConfig            `yaml:"autonomy,omitempty"`
	AutoReview AutoReviewConfig          `yaml:"auto_review,omitempty"`
	PromptsDir string                    `yaml:"prompts_dir,omitempty"`
	Models     []types.ModelConfig       `yaml:"models"`
	Projects   map[string]ProjectConfig  `yaml:"projects,omitempty"`
}

// Config is the resolved in-memory runtime configuration (alias: RuntimeConfig).
type Config struct {
	Magpie     MagpieConfig              `yaml:"magpie"`
	Providers  map[string]ProviderConfig `yaml:"providers,omitempty"`
	Defaults   DefaultsConfig            `yaml:"defaults"`
	GitPolicy  GitPolicyConfig           `yaml:"git_policy,omitempty"`
	Autonomy   AutonomyConfig            `yaml:"autonomy,omitempty"`
	AutoReview AutoReviewConfig          `yaml:"auto_review,omitempty"`
	PromptsDir string                    `yaml:"prompts_dir,omitempty"`
	Models     []types.ModelConfig       `yaml:"models"`
	Projects   map[string]ProjectConfig  `yaml:"projects,omitempty"`
}

// RuntimeConfig aliases the env-resolved Config used exclusively in memory.
type RuntimeConfig = Config

func DefaultConfigDir() string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "crossverify")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "crossverify")
	}
	return ".crossverify"
}

func DefaultConfigPath() string {
	if env := strings.TrimSpace(os.Getenv("CROSSVERIFY_CONFIG")); env != "" {
		return env
	}
	return filepath.Join(DefaultConfigDir(), "config.yaml")
}

func DefaultConfig() *Config {
	return &Config{
		Magpie: MagpieConfig{
			BaseURL:               "http://127.0.0.1:3425/v1",
			APIKey:                "magpie",
			RequestTimeoutSeconds: 360,
		},
		Providers: map[string]ProviderConfig{
			ProviderTypeMagpie: {
				Type:                  ProviderTypeMagpie,
				BaseURL:               "http://127.0.0.1:3425/v1",
				APIKey:                "magpie",
				APIFormat:             APIFormatOpenAIChat,
				RequestTimeoutSeconds: 360,
			},
		},
		Defaults: DefaultsConfig{
			WaitSeconds:             25,
			MaxRounds:               3,
			MaxTurnsPerRound:        20,
			OptionSelectionMaxTurns: DefaultOptionSelectionMaxTurns,
			SoftContextBytes:        DefaultSoftContextBytes,
			HardContextBytes:        DefaultHardContextBytes,
			ReviewerCount:           1,
			ReverifyScope:           types.ScopeFailingOnly,
			AllowSameFamily:         false,
		},
		Autonomy: DefaultAutonomyConfig(),
		Models:   []types.ModelConfig{},
		Projects: map[string]ProjectConfig{},
	}
}

func expandEnvString(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	return os.Expand(s, func(key string) string {
		return os.Getenv(key)
	})
}

func applyDefaults(cfg *Config) []string {
	var warnings []string

	legacyBaseURLRaw := strings.TrimRight(strings.TrimSpace(expandEnvString(cfg.Magpie.BaseURL)), "/")
	legacyAPIKeyRaw := strings.TrimSpace(expandEnvString(cfg.Magpie.APIKey))
	legacyTimeout := cfg.Magpie.RequestTimeoutSeconds

	cfg.Magpie.BaseURL = legacyBaseURLRaw
	if cfg.Magpie.BaseURL == "" {
		cfg.Magpie.BaseURL = DefaultBaseURLForProvider(ProviderTypeMagpie)
	}
	cfg.Magpie.APIKey = legacyAPIKeyRaw
	if cfg.Magpie.APIKey == "" {
		cfg.Magpie.APIKey = "magpie"
	}
	if cfg.Magpie.RequestTimeoutSeconds <= 0 {
		cfg.Magpie.RequestTimeoutSeconds = 360
	}

	if cfg.Providers == nil {
		cfg.Providers = map[string]ProviderConfig{}
	}
	// Resolve every explicitly configured provider without mutating any RawConfig.
	resolvedProviders := make(map[string]ProviderConfig, len(cfg.Providers)+1)
	for name, p := range cfg.Providers {
		rp := p
		if rp.Type == "" {
			if name == ProviderTypeMagpie {
				rp.Type = ProviderTypeMagpie
			} else {
				rp.Type = strings.ToLower(strings.TrimSpace(name))
			}
		} else {
			rp.Type = strings.ToLower(strings.TrimSpace(rp.Type))
		}
		rp.BaseURL = strings.TrimRight(strings.TrimSpace(expandEnvString(rp.BaseURL)), "/")
		if rp.BaseURL == "" {
			rp.BaseURL = DefaultBaseURLForProvider(rp.Type)
		}
		rp.APIKey = strings.TrimSpace(expandEnvString(rp.APIKey))
		if rp.Type == ProviderTypeMagpie && rp.APIKey == "" {
			rp.APIKey = cfg.Magpie.APIKey
		}
		rp.RoutingIdentity = strings.TrimSpace(expandEnvString(rp.RoutingIdentity))
		if rp.APIFormat == "" {
			rp.APIFormat = DefaultAPIFormatForProvider(rp.Type)
		} else {
			rp.APIFormat = strings.ToLower(strings.TrimSpace(rp.APIFormat))
		}
		if rp.RequestTimeoutSeconds <= 0 {
			if rp.Type == ProviderTypeMagpie && legacyTimeout > 0 {
				rp.RequestTimeoutSeconds = legacyTimeout
			} else {
				rp.RequestTimeoutSeconds = 360
			}
		}
		resolvedProviders[name] = rp
	}

	// Legacy magpie: vs providers["magpie"] precedence (F-012):
	// Explicit providers["magpie"] wins and emits a clear diagnostic warning if base_url conflicts.
	if explicitMagpie, hasExplicit := resolvedProviders[ProviderTypeMagpie]; hasExplicit {
		if legacyBaseURLRaw != "" && explicitMagpie.BaseURL != "" && !strings.EqualFold(legacyBaseURLRaw, explicitMagpie.BaseURL) {
			warnings = append(warnings, fmt.Sprintf("both legacy magpie.base_url (%q) and providers.magpie.base_url (%q) are configured; using providers.magpie", legacyBaseURLRaw, explicitMagpie.BaseURL))
		}
		cfg.Magpie.BaseURL = explicitMagpie.BaseURL
		if explicitMagpie.APIKey != "" {
			cfg.Magpie.APIKey = explicitMagpie.APIKey
		}
		if explicitMagpie.RequestTimeoutSeconds > 0 {
			cfg.Magpie.RequestTimeoutSeconds = explicitMagpie.RequestTimeoutSeconds
		}
	} else {
		resolvedProviders[ProviderTypeMagpie] = ProviderConfig{
			Type:                  ProviderTypeMagpie,
			BaseURL:               cfg.Magpie.BaseURL,
			APIKey:                cfg.Magpie.APIKey,
			APIFormat:             APIFormatOpenAIChat,
			RequestTimeoutSeconds: cfg.Magpie.RequestTimeoutSeconds,
		}
	}
	cfg.Providers = resolvedProviders

	if cfg.Defaults.WaitSeconds <= 0 {
		cfg.Defaults.WaitSeconds = 25
	}
	if cfg.Defaults.WaitSeconds > 50 {
		cfg.Defaults.WaitSeconds = 50
	}
	if cfg.Defaults.MaxRounds <= 0 {
		cfg.Defaults.MaxRounds = 3
	}
	if cfg.Defaults.MaxTurnsPerRound <= 0 {
		cfg.Defaults.MaxTurnsPerRound = 20
	}
	if cfg.Defaults.OptionSelectionMaxTurns == 0 {
		cfg.Defaults.OptionSelectionMaxTurns = DefaultOptionSelectionMaxTurns
	}
	if cfg.Defaults.SoftContextBytes == 0 {
		if cfg.Defaults.HardContextBytes > 0 && cfg.Defaults.HardContextBytes < DefaultSoftContextBytes {
			cfg.Defaults.SoftContextBytes = cfg.Defaults.HardContextBytes / 2
			if cfg.Defaults.SoftContextBytes <= 0 {
				cfg.Defaults.SoftContextBytes = cfg.Defaults.HardContextBytes
			}
		} else {
			cfg.Defaults.SoftContextBytes = DefaultSoftContextBytes
		}
	}
	if cfg.Defaults.HardContextBytes == 0 {
		cfg.Defaults.HardContextBytes = DefaultHardContextBytes
		if cfg.Defaults.HardContextBytes < cfg.Defaults.SoftContextBytes {
			cfg.Defaults.HardContextBytes = cfg.Defaults.SoftContextBytes * 2
		}
	}
	// Never silently raise an explicitly configured HardContextBytes ceiling.
	if cfg.Defaults.HardContextBytes < cfg.Defaults.SoftContextBytes {
		cfg.Defaults.SoftContextBytes = cfg.Defaults.HardContextBytes
	}
	if cfg.Defaults.ReviewerCount <= 0 {
		cfg.Defaults.ReviewerCount = 1
	}
	if cfg.Defaults.ReverifyScope == "" {
		cfg.Defaults.ReverifyScope = types.ScopeFailingOnly
	}
	if cfg.Defaults.ProjectReasoningBudgetUSD == 0 {
		// Normalize -0.0 to positive zero so serialization remains clean.
		cfg.Defaults.ProjectReasoningBudgetUSD = 0
	}
	cfg.Defaults.HumanEvalOperatorStateDir = strings.TrimSpace(expandEnvString(cfg.Defaults.HumanEvalOperatorStateDir))
	for i := range cfg.Models {
		if cfg.Models[i].Provider == "" {
			if cfg.Models[i].Engine == "" || cfg.Models[i].Engine == "magpie-api" || cfg.Models[i].Engine == ProviderTypeMagpie {
				cfg.Models[i].Provider = ProviderTypeMagpie
			} else {
				cfg.Models[i].Provider = strings.TrimSpace(cfg.Models[i].Engine)
			}
		}
		if cfg.Models[i].Engine == "" {
			if cfg.Models[i].Provider == ProviderTypeMagpie {
				cfg.Models[i].Engine = "magpie-api"
			} else {
				cfg.Models[i].Engine = cfg.Models[i].Provider
			}
		}
		if cfg.Models[i].APIFormat == "" {
			if p, ok := cfg.Providers[cfg.Models[i].Provider]; ok && p.APIFormat != "" {
				cfg.Models[i].APIFormat = p.APIFormat
			} else {
				cfg.Models[i].APIFormat = APIFormatOpenAIChat
			}
		} else {
			cfg.Models[i].APIFormat = strings.ToLower(strings.TrimSpace(cfg.Models[i].APIFormat))
		}
		if cfg.Models[i].Alias == "" {
			cfg.Models[i].Alias = cfg.Models[i].Model
		}
		cfg.Models[i].Family = normalizeFamily(cfg.Models[i].Family)
	}
	cfg.GitPolicy.Mode = strings.ToLower(strings.TrimSpace(cfg.GitPolicy.Mode))
	for i := range cfg.GitPolicy.ProtectedBranches {
		cfg.GitPolicy.ProtectedBranches[i] = strings.TrimSpace(cfg.GitPolicy.ProtectedBranches[i])
	}
	for i := range cfg.GitPolicy.ProtectedRefPatterns {
		cfg.GitPolicy.ProtectedRefPatterns[i] = strings.TrimSpace(cfg.GitPolicy.ProtectedRefPatterns[i])
	}
	for i := range cfg.GitPolicy.AllowedRemoteNames {
		cfg.GitPolicy.AllowedRemoteNames[i] = strings.TrimSpace(cfg.GitPolicy.AllowedRemoteNames[i])
	}
	for i := range cfg.GitPolicy.AllowedBranchPatterns {
		cfg.GitPolicy.AllowedBranchPatterns[i] = strings.TrimSpace(cfg.GitPolicy.AllowedBranchPatterns[i])
	}
	cfg.Autonomy.Mode = strings.ToLower(strings.TrimSpace(cfg.Autonomy.Mode))
	if cfg.Autonomy.Mode == "" {
		cfg.Autonomy.Mode = AutonomyModeCollaborative
	}
	if len(cfg.Autonomy.RequireConfirmationFor) == 0 {
		cfg.Autonomy.RequireConfirmationFor = DefaultAutonomyConfig().RequireConfirmationFor
	}
	for i := range cfg.Autonomy.RestrictedPaths {
		cfg.Autonomy.RestrictedPaths[i] = strings.TrimSpace(cfg.Autonomy.RestrictedPaths[i])
	}
	for i := range cfg.Autonomy.AuthorizedWorkspaces {
		cfg.Autonomy.AuthorizedWorkspaces[i].WorkspacePath = strings.TrimSpace(cfg.Autonomy.AuthorizedWorkspaces[i].WorkspacePath)
		cfg.Autonomy.AuthorizedWorkspaces[i].WorkspaceHash = strings.ToLower(strings.TrimSpace(cfg.Autonomy.AuthorizedWorkspaces[i].WorkspaceHash))
		cfg.Autonomy.AuthorizedWorkspaces[i].GrantedAt = strings.TrimSpace(cfg.Autonomy.AuthorizedWorkspaces[i].GrantedAt)
		cfg.Autonomy.AuthorizedWorkspaces[i].Note = strings.TrimSpace(cfg.Autonomy.AuthorizedWorkspaces[i].Note)
		for j := range cfg.Autonomy.AuthorizedWorkspaces[i].AllowedScopePaths {
			cfg.Autonomy.AuthorizedWorkspaces[i].AllowedScopePaths[j] = strings.TrimSpace(cfg.Autonomy.AuthorizedWorkspaces[i].AllowedScopePaths[j])
		}
	}
	for i := range cfg.Autonomy.TrustedHookHosts {
		cfg.Autonomy.TrustedHookHosts[i] = strings.ToLower(strings.TrimSpace(cfg.Autonomy.TrustedHookHosts[i]))
	}
	cfg.Autonomy.TrustedHookAuthSHA256 = strings.ToLower(strings.TrimSpace(cfg.Autonomy.TrustedHookAuthSHA256))
	if cfg.AutoReview.MaxBudgetUSDPerReview == 0 {
		cfg.AutoReview.MaxBudgetUSDPerReview = 0 // normalize -0.0 to +0.0
	}
	for i := range cfg.AutoReview.ExcludeGlobs {
		cfg.AutoReview.ExcludeGlobs[i] = strings.TrimSpace(cfg.AutoReview.ExcludeGlobs[i])
	}

	if cfg.Projects == nil {
		cfg.Projects = map[string]ProjectConfig{}
	}
	return warnings
}

// LoadRaw reads the on-disk YAML config without expanding ${ENV_VAR} placeholders or mutating defaults.
func LoadRaw(path string) (*RawConfig, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := validateOperatorPolicyYAMLNodes(&doc); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	raw := &RawConfig{}
	if doc.Kind != 0 {
		if err := doc.Decode(raw); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	return raw, nil
}

// Resolve validates and expands a RawConfig into a fresh in-memory RuntimeConfig (*Config),
// never mutating the caller's RawConfig placeholders.
func (raw *RawConfig) Resolve() (*Config, []string, error) {
	cloned := cloneRawConfig(raw)
	cfg := &Config{
		Magpie:     cloned.Magpie,
		Providers:  cloned.Providers,
		Defaults:   cloned.Defaults,
		GitPolicy:  cloned.GitPolicy,
		Autonomy:   cloned.Autonomy,
		AutoReview: cloned.AutoReview,
		PromptsDir: cloned.PromptsDir,
		Models:     cloned.Models,
		Projects:   cloned.Projects,
	}
	if cfg.Defaults.AdaptiveProjectReasoning != nil {
		v := *cfg.Defaults.AdaptiveProjectReasoning
		cfg.Defaults.AdaptiveProjectReasoning = &v
	}
	if err := validateDefaults(cfg); err != nil {
		return nil, nil, err
	}
	warnings := applyDefaults(cfg)
	return cfg, warnings, nil
}

// LoadWithWarnings reads, validates, and resolves the config file, returning diagnostic warnings.
func LoadWithWarnings(path string) (*Config, []string, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	raw, err := LoadRaw(path)
	if err != nil {
		return nil, nil, err
	}
	cfg, warnings, err := raw.Resolve()
	if err != nil {
		return nil, nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, warnings, nil
}

func Load(path string) (*Config, error) {
	cfg, _, err := LoadWithWarnings(path)
	return cfg, err
}

// Validate validates configuration invariants without mutating cfg.
func Validate(cfg *Config) error {
	return validateDefaults(cfg)
}

func validateDefaults(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	d := &cfg.Defaults
	if err := ValidateOverrideMaxTurns(d.DesignMaxTurns); err != nil {
		return fmt.Errorf("defaults.design_max_turns: %w", err)
	}
	if err := ValidateOverrideMaxTurns(d.OptionSelectionMaxTurns); err != nil {
		return fmt.Errorf("defaults.option_selection_max_turns: %w", err)
	}
	if err := ValidateOverrideMaxTurns(d.ReverifyMaxTurns); err != nil {
		return fmt.Errorf("defaults.reverify_max_turns: %w", err)
	}
	if d.SoftContextBytes < 0 {
		return fmt.Errorf("defaults.soft_context_bytes must be >= 0")
	}
	if d.HardContextBytes < 0 {
		return fmt.Errorf("defaults.hard_context_bytes must be >= 0")
	}
	if d.SoftContextBytes > 0 && d.HardContextBytes > 0 && d.HardContextBytes < d.SoftContextBytes {
		return fmt.Errorf("defaults.hard_context_bytes (%d) must be >= soft_context_bytes (%d)", d.HardContextBytes, d.SoftContextBytes)
	}
	if math.IsNaN(d.ProjectReasoningBudgetUSD) || math.IsInf(d.ProjectReasoningBudgetUSD, 0) || d.ProjectReasoningBudgetUSD < 0 {
		return fmt.Errorf("defaults.project_reasoning_budget_usd must be finite and >= 0")
	}
	var err error
	if d.DesignReasoningEffort, err = ValidateReasoningEffort(d.DesignReasoningEffort); err != nil {
		return fmt.Errorf("defaults.design_reasoning_effort: %w", err)
	}
	if d.OptionSelectionReasoningEffort, err = ValidateReasoningEffort(d.OptionSelectionReasoningEffort); err != nil {
		return fmt.Errorf("defaults.option_selection_reasoning_effort: %w", err)
	}
	if d.ReverifyReasoningEffort, err = ValidateReasoningEffort(d.ReverifyReasoningEffort); err != nil {
		return fmt.Errorf("defaults.reverify_reasoning_effort: %w", err)
	}
	if err := ValidateGitPolicy(&cfg.GitPolicy); err != nil {
		return err
	}
	if err := ValidateAutonomy(&cfg.Autonomy); err != nil {
		return err
	}
	if err := ValidateAutoReview(&cfg.AutoReview); err != nil {
		return err
	}
	for name, p := range cfg.Providers {
		pType := strings.TrimSpace(p.Type)
		if pType == "" && name == ProviderTypeMagpie {
			pType = ProviderTypeMagpie
		}
		if _, err := ValidateProviderType(pType); err != nil {
			return fmt.Errorf("providers.%s.type: %w", name, err)
		}
		if _, err := ValidateAPIFormat(p.APIFormat); err != nil {
			return fmt.Errorf("providers.%s.api_format: %w", name, err)
		}
		if p.BillingOverheadMultiplier < 0 {
			return fmt.Errorf("providers.%s.billing_overhead_multiplier must be >= 0", name)
		}
		if p.BillingMaxInputOverheadTokens < 0 {
			return fmt.Errorf("providers.%s.billing_max_input_overhead_tokens must be >= 0", name)
		}
	}
	for i := range cfg.Models {
		// Preserve backward compatibility with existing configs that specify provider-specific
		// baseline reasoning_effort values outside the v1.1 override enum (F-007).
		cfg.Models[i].ReasoningEffort = strings.TrimSpace(cfg.Models[i].ReasoningEffort)
		if _, err := ValidateAPIFormat(cfg.Models[i].APIFormat); err != nil {
			return fmt.Errorf("models[%d] (%s).api_format: %w", i, cfg.Models[i].Alias, err)
		}
	}
	return nil
}

// Save atomically persists ONLY a *RawConfig so resolved runtime secrets can never be written to disk.
func Save(path string, raw *RawConfig) error {
	if raw == nil {
		return errors.New("raw config is nil")
	}
	if path == "" {
		path = DefaultConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := yaml.Marshal(raw)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("rename config: %w", err2)
		}
	}
	return nil
}

// NormalizeWorkspacePath produces a canonical case/separator-normalized absolute key
// so Windows drive casing (d:\ vs D:/) and trailing slashes always match reliably.
func NormalizeWorkspacePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("workspace_path is empty")
	}
	abs, err := filepath.Abs(filepath.FromSlash(p))
	if err != nil {
		return "", fmt.Errorf("resolve workspace path: %w", err)
	}
	if eval, err := filepath.EvalSymlinks(abs); err == nil {
		abs = eval
	}
	cleaned := filepath.Clean(abs)
	slashed := filepath.ToSlash(cleaned)
	if len(slashed) >= 2 && slashed[1] == ':' {
		slashed = strings.ToLower(slashed[:1]) + slashed[1:]
	}
	slashed = strings.TrimRight(slashed, "/")
	if len(slashed) == 2 && slashed[1] == ':' {
		slashed += "/"
	}
	return slashed, nil
}

func canonicalCommandsHash(cmds map[string]types.VerifyCommand) (string, error) {
	keys := make([]string, 0, len(cmds))
	for k := range cmds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type item struct {
		ID  string              `json:"id"`
		Cmd types.VerifyCommand `json:"cmd"`
	}
	ordered := make([]item, 0, len(keys))
	for _, k := range keys {
		ordered = append(ordered, item{ID: k, Cmd: cmds[k]})
	}
	b, err := json.Marshal(ordered)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func loadRepoConfig(workspacePath string) (*RepoConfig, bool, error) {
	repoCfgPath := filepath.Join(workspacePath, ".crossverify.yaml")
	data, err := os.ReadFile(repoCfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, err
	}
	rc := &RepoConfig{}
	if err := yaml.Unmarshal(data, rc); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", repoCfgPath, err)
	}
	return rc, true, nil
}

func findProjectEntry(cfg *Config, normWS string) (ProjectConfig, bool) {
	if cfg == nil || len(cfg.Projects) == 0 {
		return ProjectConfig{}, false
	}
	for k, v := range cfg.Projects {
		nk, err := NormalizeWorkspacePath(k)
		if err != nil {
			continue
		}
		if nk == normWS || (runtime.GOOS == "windows" && strings.EqualFold(nk, normWS)) {
			return v, true
		}
	}
	return ProjectConfig{}, false
}

// TrustWorkspaceCommands hashes .crossverify.yaml verify_commands in workspacePath
// and saves the trusted SHA-256 into global config at cfgPath.
func TrustWorkspaceCommands(cfgPath, workspacePath string) (string, []string, error) {
	normWS, err := NormalizeWorkspacePath(workspacePath)
	if err != nil {
		return "", nil, err
	}
	rc, exists, err := loadRepoConfig(filepath.FromSlash(normWS))
	if err != nil {
		return "", nil, err
	}
	if !exists || len(rc.VerifyCommands) == 0 {
		return "", nil, fmt.Errorf("no verify_commands found in %s/.crossverify.yaml", normWS)
	}
	sha, err := canonicalCommandsHash(rc.VerifyCommands)
	if err != nil {
		return "", nil, err
	}
	// Load RawConfig WITHOUT env expansion or default mutation so ${VAR} placeholders stay intact.
	rawCfg, loadErr := LoadRaw(cfgPath)
	if loadErr != nil {
		if errors.Is(loadErr, os.ErrNotExist) {
			rawCfg = &RawConfig{}
		} else {
			return "", nil, loadErr
		}
	}
	if rawCfg.Projects == nil {
		rawCfg.Projects = map[string]ProjectConfig{}
	}
	// Remove any differently-cased alias key for the same normalized path.
	for k := range rawCfg.Projects {
		if nk, e := NormalizeWorkspacePath(k); e == nil && (nk == normWS || (runtime.GOOS == "windows" && strings.EqualFold(nk, normWS))) && k != normWS {
			existing := rawCfg.Projects[k]
			delete(rawCfg.Projects, k)
			rawCfg.Projects[normWS] = existing
		}
	}
	entry := rawCfg.Projects[normWS]
	entry.TrustedRepoSHA256 = sha
	rawCfg.Projects[normWS] = entry
	if err := Save(cfgPath, rawCfg); err != nil {
		return "", nil, err
	}
	names := make([]string, 0, len(rc.VerifyCommands))
	for k := range rc.VerifyCommands {
		names = append(names, k)
	}
	sort.Strings(names)
	return sha, names, nil
}

// ResolveTrustedCommands returns only explicitly trusted verification commands for workspacePath
// plus warnings if a repo-local .crossverify.yaml exists but is untrusted or modified.
func ResolveTrustedCommands(cfg *Config, workspacePath string) (map[string]types.VerifyCommand, []string) {
	out := map[string]types.VerifyCommand{}
	var warnings []string

	normWS, err := NormalizeWorkspacePath(workspacePath)
	if err != nil {
		return out, warnings
	}
	proj, hasProj := findProjectEntry(cfg, normWS)

	// 1. Directly configured global commands are always trusted.
	// Operator global config.yaml may explicitly grant execution_safe=true.
	if hasProj {
		for k, v := range proj.VerifyCommands {
			if len(v.Cmd) > 0 {
				if v.TimeoutSeconds <= 0 {
					v.TimeoutSeconds = 120
				}
				v.Cmd = append([]string(nil), v.Cmd...)
				out[k] = v
			}
		}
	}

	// 2. Repo-local .crossverify.yaml commands require exact SHA-256 trust match.
	rc, exists, err := loadRepoConfig(filepath.FromSlash(normWS))
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("ignoring invalid .crossverify.yaml: %v", err))
		return out, warnings
	}
	if !exists || len(rc.VerifyCommands) == 0 {
		return out, warnings
	}
	sha, err := canonicalCommandsHash(rc.VerifyCommands)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("failed to hash .crossverify.yaml: %v", err))
		return out, warnings
	}
	if !hasProj || proj.TrustedRepoSHA256 == "" {
		warnings = append(warnings, fmt.Sprintf("untrusted .crossverify.yaml detected in %s; run `crossverify trust add %q` to enable verifier self-run commands", normWS, workspacePath))
		return out, warnings
	}
	if !strings.EqualFold(proj.TrustedRepoSHA256, sha) {
		warnings = append(warnings, fmt.Sprintf(".crossverify.yaml in %s has changed since it was trusted (hash mismatch); ignoring repo commands until re-trusted with `crossverify trust add`", normWS))
		return out, warnings
	}
	repoKeys := make([]string, 0, len(rc.VerifyCommands))
	for k := range rc.VerifyCommands {
		repoKeys = append(repoKeys, k)
	}
	sort.Strings(repoKeys)
	for _, k := range repoKeys {
		v := rc.VerifyCommands[k]
		if _, existsGlobal := out[k]; !existsGlobal && len(v.Cmd) > 0 {
			if v.TimeoutSeconds <= 0 {
				v.TimeoutSeconds = 120
			}
			v.Cmd = append([]string(nil), v.Cmd...)
			if v.ExecutionSafe {
				warnings = append(warnings, fmt.Sprintf("repo .crossverify.yaml command %q attempted to set execution_safe=true; stripping to false (configure execution_safe in operator global config.yaml)", k))
			}
			// Defense-in-depth: repo .crossverify.yaml must never grant execution_safe=true.
			v.ExecutionSafe = false
			out[k] = v
		}
	}
	return out, warnings
}

// ResolveProjectDenyGlobs returns extra sensitive-file deny globs configured globally
// for a workspace merged additively with any deny_globs declared in repo-local .crossverify.yaml.
// Repo-local deny_globs can only restrict visibility further and never weaken built-in or global rules.
func ResolveProjectDenyGlobs(cfg *Config, workspacePath string) []string {
	normWS, err := NormalizeWorkspacePath(workspacePath)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(globs []string) {
		for _, g := range globs {
			g = strings.TrimSpace(g)
			if g == "" || seen[g] {
				continue
			}
			seen[g] = true
			out = append(out, g)
		}
	}
	if proj, ok := findProjectEntry(cfg, normWS); ok {
		add(proj.DenyGlobs)
	}
	if rc, exists, rerr := loadRepoConfig(filepath.FromSlash(normWS)); rerr == nil && exists {
		add(rc.DenyGlobs)
	}
	return out
}
