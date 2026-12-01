package config

import (
	"fmt"
	"strings"

	"crossverify/internal/types"
)

type SelectionRequest struct {
	HostFamily      string
	Models          []string
	ReviewerCount   int
	TargetFamilies  []string
	AllowSameFamily bool
}

// DetectHostFamily resolves host model family in strict precedence order:
// 1. explicit caller_family arg
// 2. CROSSVERIFY_HOST_FAMILY env var
// 3. MCP initialize clientInfo.name heuristic
func DetectHostFamily(explicitCaller, envFamily, mcpClientName string) string {
	if f := normalizeFamily(explicitCaller); f != "" {
		return f
	}
	if f := normalizeFamily(envFamily); f != "" {
		return f
	}
	name := strings.ToLower(strings.TrimSpace(mcpClientName))
	switch {
	case strings.Contains(name, "antigravity") || name == "agy" || strings.HasPrefix(name, "agy-") || strings.Contains(name, "gemini"):
		return "google"
	case strings.Contains(name, "codex") || strings.Contains(name, "openai") || strings.Contains(name, "chatgpt"):
		return "openai"
	case strings.Contains(name, "claude") || strings.Contains(name, "anthropic"):
		return "anthropic"
	default:
		return ""
	}
}

func normalizeFamily(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "gemini", "antigravity":
		return "google"
	case "chatgpt", "codex":
		return "openai"
	case "claude":
		return "anthropic"
	default:
		return s
	}
}

func findConfiguredModel(models []types.ModelConfig, query string) (types.ModelConfig, bool) {
	q := strings.TrimSpace(query)
	for _, m := range models {
		if strings.EqualFold(m.Alias, q) || strings.EqualFold(m.Model, q) {
			return m, true
		}
	}
	return types.ModelConfig{}, false
}

// SelectReviewers chooses 1..N reviewer models according to explicit pinning or
// priority-ordered cross-family auto-selection, failing closed when host family is unknown.
func SelectReviewers(cfg *Config, req SelectionRequest) ([]types.ModelConfig, error) {
	if cfg == nil || len(cfg.Models) == 0 {
		return nil, fmt.Errorf("no reviewer models configured in config.yaml; run `crossverify doctor` to inspect configuration")
	}

	hostFamily := normalizeFamily(req.HostFamily)
	allowSame := req.AllowSameFamily || cfg.Defaults.AllowSameFamily

	// Path 1: Explicit model pinning overrides reviewer_count.
	if len(req.Models) > 0 {
		selected := make([]types.ModelConfig, 0, len(req.Models))
		seen := map[string]bool{}
		for _, q := range req.Models {
			m, ok := findConfiguredModel(cfg.Models, q)
			if !ok {
				return nil, fmt.Errorf("requested model %q is not configured in config.yaml; add it under models: or run `crossverify doctor`", q)
			}
			if hostFamily != "" && strings.EqualFold(normalizeFamily(m.Family), hostFamily) && !allowSame {
				return nil, fmt.Errorf("model %q belongs to host family %q (same-family review blocked); pick a different family or set allow_same_family=true", m.Alias, hostFamily)
			}
			key := strings.ToLower(m.Alias)
			if !seen[key] {
				seen[key] = true
				selected = append(selected, m)
			}
		}
		return selected, nil
	}

	// Path 2: Auto-selection requires known host_family or explicit target_families (fail closed).
	targetFamSet := map[string]bool{}
	for _, tf := range req.TargetFamilies {
		if nf := normalizeFamily(tf); nf != "" {
			targetFamSet[nf] = true
		}
	}
	if hostFamily == "" && len(targetFamSet) == 0 {
		return nil, fmt.Errorf("cannot determine host model family (fail-closed to prevent accidental same-family review); set CROSSVERIFY_HOST_FAMILY or pass caller_family/models")
	}

	count := req.ReviewerCount
	if count <= 0 {
		count = cfg.Defaults.ReviewerCount
	}
	if count <= 0 {
		count = 1
	}

	eligible := make([]types.ModelConfig, 0, len(cfg.Models))
	for _, m := range cfg.Models {
		mFam := normalizeFamily(m.Family)
		if hostFamily != "" && strings.EqualFold(mFam, hostFamily) && !allowSame {
			continue
		}
		if len(targetFamSet) > 0 && !targetFamSet[mFam] {
			continue
		}
		eligible = append(eligible, m)
	}
	if len(eligible) == 0 {
		return nil, fmt.Errorf("no eligible reviewer models found for host_family=%q (target_families=%v); check config.yaml or run `crossverify doctor`", hostFamily, req.TargetFamilies)
	}
	if count > len(eligible) {
		count = len(eligible)
	}

	// Pick distinct non-host families first, then fill remaining slots in priority order.
	selected := make([]types.ModelConfig, 0, count)
	usedIdx := make([]bool, len(eligible))
	usedFamily := map[string]bool{}

	for i, m := range eligible {
		if len(selected) >= count {
			break
		}
		fam := normalizeFamily(m.Family)
		if !usedFamily[fam] {
			usedFamily[fam] = true
			usedIdx[i] = true
			selected = append(selected, m)
		}
	}
	for i, m := range eligible {
		if len(selected) >= count {
			break
		}
		if !usedIdx[i] {
			usedIdx[i] = true
			selected = append(selected, m)
		}
	}
	return selected, nil
}

// FallbackCandidates returns ordered failover candidates for auto-routing (same target family first,
// then other eligible non-host families, never including hostFamily or active peer models).
func FallbackCandidates(cfg *Config, primary types.ModelConfig, hostFamily string, targetFamilies []string, allowSame bool, excludeAliases []string) []types.ModelConfig {
	hostFamily = normalizeFamily(hostFamily)
	primaryFam := normalizeFamily(primary.Family)
	targetFamSet := map[string]bool{}
	for _, tf := range targetFamilies {
		if nf := normalizeFamily(tf); nf != "" {
			targetFamSet[nf] = true
		}
	}
	excluded := map[string]bool{
		strings.ToLower(primary.Alias): true,
		strings.ToLower(primary.Model): true,
	}
	for _, ex := range excludeAliases {
		if ex = strings.ToLower(strings.TrimSpace(ex)); ex != "" {
			excluded[ex] = true
		}
	}

	var sameFam, otherFam []types.ModelConfig
	for _, m := range cfg.Models {
		if excluded[strings.ToLower(m.Alias)] || excluded[strings.ToLower(m.Model)] {
			continue
		}
		mFam := normalizeFamily(m.Family)
		if hostFamily != "" && strings.EqualFold(mFam, hostFamily) && !allowSame {
			continue
		}
		if len(targetFamSet) > 0 && !targetFamSet[mFam] {
			continue
		}
		if strings.EqualFold(mFam, primaryFam) {
			sameFam = append(sameFam, m)
		} else {
			otherFam = append(otherFam, m)
		}
	}
	return append(sameFam, otherFam...)
}
