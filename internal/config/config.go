package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	DefaultOptionSelectionMaxTurns = 12
	DefaultSoftContextBytes        = 524288
	DefaultHardContextBytes        = 1048576
	MinOverrideMaxTurns            = 4
	MaxOverrideMaxTurns            = 40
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
}

type RepoConfig struct {
	VerifyCommands map[string]types.VerifyCommand `yaml:"verify_commands,omitempty"`
	DenyGlobs      []string                       `yaml:"deny_globs,omitempty"`
}

type Config struct {
	Magpie     MagpieConfig              `yaml:"magpie"`
	Defaults   DefaultsConfig            `yaml:"defaults"`
	PromptsDir string                    `yaml:"prompts_dir,omitempty"`
	Models     []types.ModelConfig       `yaml:"models"`
	Projects   map[string]ProjectConfig  `yaml:"projects,omitempty"`
}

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

func applyDefaults(cfg *Config) {
	cfg.Magpie.BaseURL = strings.TrimRight(strings.TrimSpace(expandEnvString(cfg.Magpie.BaseURL)), "/")
	if cfg.Magpie.BaseURL == "" {
		cfg.Magpie.BaseURL = "http://127.0.0.1:3425/v1"
	}
	cfg.Magpie.APIKey = strings.TrimSpace(expandEnvString(cfg.Magpie.APIKey))
	if cfg.Magpie.APIKey == "" {
		cfg.Magpie.APIKey = "magpie"
	}
	if cfg.Magpie.RequestTimeoutSeconds <= 0 {
		cfg.Magpie.RequestTimeoutSeconds = 360
	}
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
	for i := range cfg.Models {
		if cfg.Models[i].Engine == "" {
			cfg.Models[i].Engine = "magpie-api"
		}
		if cfg.Models[i].APIFormat == "" {
			cfg.Models[i].APIFormat = "openai_chat"
		}
		if cfg.Models[i].Alias == "" {
			cfg.Models[i].Alias = cfg.Models[i].Model
		}
		cfg.Models[i].Family = normalizeFamily(cfg.Models[i].Family)
	}
	if cfg.Projects == nil {
		cfg.Projects = map[string]ProjectConfig{}
	}
}

func Load(path string) (*Config, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := validateDefaults(cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	applyDefaults(cfg)
	return cfg, nil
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
	for i := range cfg.Models {
		// Preserve backward compatibility with existing configs that specify provider-specific
		// baseline reasoning_effort values outside the v1.1 override enum (F-007).
		cfg.Models[i].ReasoningEffort = strings.TrimSpace(cfg.Models[i].ReasoningEffort)
	}
	return nil
}

func Save(path string, cfg *Config) error {
	if path == "" {
		path = DefaultConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := yaml.Marshal(cfg)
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
	// Load raw config WITHOUT env expansion or default mutation so ${VAR} placeholders stay intact.
	cfg := &Config{}
	if rawData, readErr := os.ReadFile(cfgPath); readErr == nil {
		if err := yaml.Unmarshal(rawData, cfg); err != nil {
			return "", nil, fmt.Errorf("parse config %s: %w", cfgPath, err)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return "", nil, fmt.Errorf("read config %s: %w", cfgPath, readErr)
	}
	if cfg.Projects == nil {
		cfg.Projects = map[string]ProjectConfig{}
	}
	// Remove any differently-cased alias key for the same normalized path.
	for k := range cfg.Projects {
		if nk, e := NormalizeWorkspacePath(k); e == nil && (nk == normWS || (runtime.GOOS == "windows" && strings.EqualFold(nk, normWS))) && k != normWS {
			existing := cfg.Projects[k]
			delete(cfg.Projects, k)
			cfg.Projects[normWS] = existing
		}
	}
	entry := cfg.Projects[normWS]
	entry.TrustedRepoSHA256 = sha
	cfg.Projects[normWS] = entry
	if err := Save(cfgPath, cfg); err != nil {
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
	if hasProj {
		for k, v := range proj.VerifyCommands {
			if len(v.Cmd) > 0 {
				if v.TimeoutSeconds <= 0 {
					v.TimeoutSeconds = 120
				}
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
	for k, v := range rc.VerifyCommands {
		if _, existsGlobal := out[k]; !existsGlobal && len(v.Cmd) > 0 {
			if v.TimeoutSeconds <= 0 {
				v.TimeoutSeconds = 120
			}
			out[k] = v
		}
	}
	return out, warnings
}

// ResolveProjectDenyGlobs returns any extra sensitive-file deny globs configured globally for a workspace.
func ResolveProjectDenyGlobs(cfg *Config, workspacePath string) []string {
	normWS, err := NormalizeWorkspacePath(workspacePath)
	if err != nil {
		return nil
	}
	proj, ok := findProjectEntry(cfg, normWS)
	if !ok {
		return nil
	}
	return proj.DenyGlobs
}
