package config

import (
	"fmt"
	"strings"

	"crossverify/internal/types"
)

const (
	ProviderTypeMagpie       = "magpie"
	ProviderTypeOpenAICompat = "openai_compat"
	ProviderTypeAnthropic    = "anthropic"
	ProviderTypeGoogleGemini = "google_gemini"
	ProviderTypeOllama       = "ollama"
)

const (
	APIFormatOpenAIChat            = "openai_chat"
	APIFormatOpenAIResponses       = "openai_responses"
	APIFormatAnthropicMessages     = "anthropic_messages"
	APIFormatGeminiGenerateContent = "gemini_generate_content"
	APIFormatOllamaChat            = "ollama_chat"
)

// EgressPolicy restricts outbound model/provider destinations for a workspace.
type EgressPolicy struct {
	LocalOnly        bool     `yaml:"local_only,omitempty" json:"local_only,omitempty"`
	AllowedProviders []string `yaml:"allowed_providers,omitempty" json:"allowed_providers,omitempty"`
	AllowedHosts     []string `yaml:"allowed_hosts,omitempty" json:"allowed_hosts,omitempty"`
}

// ProviderConfig defines a named model provider endpoint and its billing ceiling metadata.
type ProviderConfig struct {
	Type                          string                        `yaml:"type" json:"type"`
	BaseURL                       string                        `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	APIKey                        string                        `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	APIFormat                     string                        `yaml:"api_format,omitempty" json:"api_format,omitempty"`
	RoutingIdentity               string                        `yaml:"routing_identity,omitempty" json:"routing_identity,omitempty"`
	RequestTimeoutSeconds         int                           `yaml:"request_timeout_seconds,omitempty" json:"request_timeout_seconds,omitempty"`
	BillingOverheadMultiplier     float64                       `yaml:"billing_overhead_multiplier,omitempty" json:"billing_overhead_multiplier,omitempty"`
	BillingMaxInputOverheadTokens int                           `yaml:"billing_max_input_overhead_tokens,omitempty" json:"billing_max_input_overhead_tokens,omitempty"`
	SupportsPreflightCount        bool                          `yaml:"supports_preflight_count,omitempty" json:"supports_preflight_count,omitempty"`
	Pricing                       map[string]types.ModelPricing `yaml:"pricing,omitempty" json:"pricing,omitempty"`
	FallbackPricingPer1M          *types.ModelPricing           `yaml:"fallback_pricing_per_1m,omitempty" json:"fallback_pricing_per_1m,omitempty"`
}

// ValidateProviderType verifies that a provider type is one of the 5 supported adapters.
func ValidateProviderType(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case ProviderTypeMagpie, ProviderTypeOpenAICompat, ProviderTypeAnthropic, ProviderTypeGoogleGemini, ProviderTypeOllama:
		return v, nil
	default:
		return "", fmt.Errorf("invalid provider type %q (allowed: %s, %s, %s, %s, %s)",
			raw, ProviderTypeMagpie, ProviderTypeOpenAICompat, ProviderTypeAnthropic, ProviderTypeGoogleGemini, ProviderTypeOllama)
	}
}

// ValidateAPIFormat verifies an optional api_format string ("" inherits provider default).
func ValidateAPIFormat(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	switch v {
	case APIFormatOpenAIChat, APIFormatOpenAIResponses, APIFormatAnthropicMessages, APIFormatGeminiGenerateContent, APIFormatOllamaChat:
		return v, nil
	default:
		return "", fmt.Errorf("invalid api_format %q (allowed: %s, %s, %s, %s, %s)",
			raw, APIFormatOpenAIChat, APIFormatOpenAIResponses, APIFormatAnthropicMessages, APIFormatGeminiGenerateContent, APIFormatOllamaChat)
	}
}

// DefaultAPIFormatForProvider returns the default wire dialect for a provider type.
func DefaultAPIFormatForProvider(providerType string) string {
	switch strings.ToLower(strings.TrimSpace(providerType)) {
	case ProviderTypeAnthropic:
		return APIFormatAnthropicMessages
	case ProviderTypeGoogleGemini:
		return APIFormatGeminiGenerateContent
	case ProviderTypeOllama:
		return APIFormatOllamaChat
	default:
		return APIFormatOpenAIChat
	}
}

// DefaultBaseURLForProvider returns the standard endpoint URL for a provider type when omitted.
func DefaultBaseURLForProvider(providerType string) string {
	switch strings.ToLower(strings.TrimSpace(providerType)) {
	case ProviderTypeMagpie:
		return "http://127.0.0.1:3425/v1"
	case ProviderTypeOpenAICompat:
		return "https://api.openai.com/v1"
	case ProviderTypeAnthropic:
		return "https://api.anthropic.com"
	case ProviderTypeGoogleGemini:
		return "https://generativelanguage.googleapis.com"
	case ProviderTypeOllama:
		return "http://127.0.0.1:11434"
	default:
		return ""
	}
}

// ResolveModelProvider returns the provider name and config for a ModelConfig.
// Legacy models with empty Provider and engine ""/"magpie-api" resolve to providers["magpie"].
func (c *Config) ResolveModelProvider(m types.ModelConfig) (string, ProviderConfig, error) {
	if c == nil {
		return "", ProviderConfig{}, fmt.Errorf("nil config")
	}
	name := strings.TrimSpace(m.Provider)
	if name == "" {
		eng := strings.TrimSpace(m.Engine)
		if eng == "" || eng == "magpie-api" || eng == ProviderTypeMagpie {
			name = ProviderTypeMagpie
		} else {
			name = eng
		}
	}
	if p, ok := c.Providers[name]; ok {
		return name, p, nil
	}
	if name == ProviderTypeMagpie {
		return ProviderTypeMagpie, ProviderConfig{
			Type:                  ProviderTypeMagpie,
			BaseURL:               c.Magpie.BaseURL,
			APIKey:                c.Magpie.APIKey,
			APIFormat:             APIFormatOpenAIChat,
			RequestTimeoutSeconds: c.Magpie.RequestTimeoutSeconds,
		}, nil
	}
	return "", ProviderConfig{}, fmt.Errorf("provider %q referenced by model %q is not configured", name, m.Alias)
}

// ResolveModelPricing returns the effective pricing for a model (model override > provider model table > provider fallback).
func (c *Config) ResolveModelPricing(m types.ModelConfig) (*types.ModelPricing, bool) {
	if m.Pricing != nil && m.Pricing.IsConfigured() {
		cp := *m.Pricing
		return &cp, true
	}
	if c == nil {
		return nil, false
	}
	_, p, err := c.ResolveModelProvider(m)
	if err != nil {
		return nil, false
	}
	// Ollama / local zero-cost endpoints have explicit zero pricing.
	if p.Type == ProviderTypeOllama {
		return &types.ModelPricing{}, true
	}
	if len(p.Pricing) > 0 {
		if pr, ok := p.Pricing[m.Model]; ok && pr.IsConfigured() {
			cp := pr
			return &cp, true
		}
		if pr, ok := p.Pricing[m.Alias]; ok && pr.IsConfigured() {
			cp := pr
			return &cp, true
		}
	}
	if p.FallbackPricingPer1M != nil && p.FallbackPricingPer1M.IsConfigured() {
		cp := *p.FallbackPricingPer1M
		return &cp, true
	}
	return nil, false
}

// ResolveProjectEgressPolicy returns the workspace-specific EgressPolicy if configured.
func ResolveProjectEgressPolicy(cfg *Config, workspacePath string) *EgressPolicy {
	if cfg == nil || len(cfg.Projects) == 0 {
		return nil
	}
	normWS, err := NormalizeWorkspacePath(workspacePath)
	if err != nil {
		return nil
	}
	proj, ok := findProjectEntry(cfg, normWS)
	if !ok || proj.EgressPolicy == nil {
		return nil
	}
	cp := *proj.EgressPolicy
	cp.AllowedProviders = append([]string(nil), proj.EgressPolicy.AllowedProviders...)
	cp.AllowedHosts = append([]string(nil), proj.EgressPolicy.AllowedHosts...)
	return &cp
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneRawConfig(raw *RawConfig) *RawConfig {
	if raw == nil {
		return &RawConfig{}
	}
	out := *raw
	out.GitPolicy.ProtectedBranches = cloneStringSlice(raw.GitPolicy.ProtectedBranches)
	out.GitPolicy.ProtectedRefPatterns = cloneStringSlice(raw.GitPolicy.ProtectedRefPatterns)
	out.GitPolicy.AllowedRemoteNames = cloneStringSlice(raw.GitPolicy.AllowedRemoteNames)
	out.GitPolicy.AllowedBranchPatterns = cloneStringSlice(raw.GitPolicy.AllowedBranchPatterns)
	out.Autonomy.ExecSandboxWrapper = cloneStringSlice(raw.Autonomy.ExecSandboxWrapper)
	out.Autonomy.RequireConfirmationFor = cloneStringSlice(raw.Autonomy.RequireConfirmationFor)
	out.Autonomy.RestrictedPaths = cloneStringSlice(raw.Autonomy.RestrictedPaths)
	out.Autonomy.TrustedHookHosts = cloneStringSlice(raw.Autonomy.TrustedHookHosts)
	if raw.Autonomy.AuthorizedWorkspaces != nil {
		out.Autonomy.AuthorizedWorkspaces = make([]WorkspaceWriteGrant, len(raw.Autonomy.AuthorizedWorkspaces))
		for i, grant := range raw.Autonomy.AuthorizedWorkspaces {
			cp := grant
			cp.AllowedScopePaths = cloneStringSlice(grant.AllowedScopePaths)
			out.Autonomy.AuthorizedWorkspaces[i] = cp
		}
	}
	if raw.Autonomy.RequireTaskApproval != nil {
		v := *raw.Autonomy.RequireTaskApproval
		out.Autonomy.RequireTaskApproval = &v
	}
	if raw.AutoReview.Enabled != nil {
		v := *raw.AutoReview.Enabled
		out.AutoReview.Enabled = &v
	}
	if raw.AutoReview.DebounceSeconds != nil {
		v := *raw.AutoReview.DebounceSeconds
		out.AutoReview.DebounceSeconds = &v
	}
	if raw.AutoReview.HookWaitSeconds != nil {
		v := *raw.AutoReview.HookWaitSeconds
		out.AutoReview.HookWaitSeconds = &v
	}
	out.AutoReview.ExcludeGlobs = cloneStringSlice(raw.AutoReview.ExcludeGlobs)
	if raw.Providers != nil {
		out.Providers = make(map[string]ProviderConfig, len(raw.Providers))
		for k, p := range raw.Providers {
			cp := p
			if p.Pricing != nil {
				cp.Pricing = make(map[string]types.ModelPricing, len(p.Pricing))
				for mk, mp := range p.Pricing {
					cp.Pricing[mk] = mp
				}
			}
			if p.FallbackPricingPer1M != nil {
				fp := *p.FallbackPricingPer1M
				cp.FallbackPricingPer1M = &fp
			}
			out.Providers[k] = cp
		}
	}
	if raw.Models != nil {
		out.Models = make([]types.ModelConfig, len(raw.Models))
		for i, m := range raw.Models {
			cp := m
			if m.Pricing != nil {
				mp := *m.Pricing
				cp.Pricing = &mp
			}
			out.Models[i] = cp
		}
	}
	if raw.Projects != nil {
		out.Projects = make(map[string]ProjectConfig, len(raw.Projects))
		for k, pr := range raw.Projects {
			cp := pr
			if pr.VerifyCommands != nil {
				cp.VerifyCommands = make(map[string]types.VerifyCommand, len(pr.VerifyCommands))
				for ck, cv := range pr.VerifyCommands {
					cvCopy := cv
					cvCopy.Cmd = append([]string(nil), cv.Cmd...)
					cp.VerifyCommands[ck] = cvCopy
				}
			}
			cp.DenyGlobs = append([]string(nil), pr.DenyGlobs...)
			if pr.EgressPolicy != nil {
				ep := *pr.EgressPolicy
				ep.AllowedProviders = append([]string(nil), pr.EgressPolicy.AllowedProviders...)
				ep.AllowedHosts = append([]string(nil), pr.EgressPolicy.AllowedHosts...)
				cp.EgressPolicy = &ep
			}
			out.Projects[k] = cp
		}
	}
	return &out
}
