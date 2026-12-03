package orchestrator

import (
	"errors"
	"fmt"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/types"
)

func normalizeAndValidateOptions(opts []types.CandidateOption) ([]types.CandidateOption, error) {
	if len(opts) < 2 {
		return nil, errors.New("audit_type \"option_selection\" requires at least 2 candidate options in options[]")
	}
	seen := map[string]bool{}
	out := make([]types.CandidateOption, 0, len(opts))
	for i, o := range opts {
		id := strings.TrimSpace(o.ID)
		title := strings.TrimSpace(o.Title)
		summary := strings.TrimSpace(o.Summary)
		if id == "" {
			return nil, fmt.Errorf("options[%d].id is required", i)
		}
		if gate.IsReservedOptionID(id) {
			return nil, fmt.Errorf("options[%d].id %q is reserved (NONE and ALTERNATIVE cannot be candidate option IDs)", i, id)
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate candidate option id %q", id)
		}
		seen[id] = true
		if title == "" && summary == "" {
			return nil, fmt.Errorf("options[%q] requires a title or summary", id)
		}
		out = append(out, types.CandidateOption{ID: id, Title: title, Summary: summary})
	}
	return out, nil
}

func optionIDs(opts []types.CandidateOption) []string {
	ids := make([]string, 0, len(opts))
	for _, o := range opts {
		if id := strings.TrimSpace(o.ID); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func resolveEffectiveMaxTurns(cfg *config.Config, auditType types.AuditType, isSubstantiveReverify bool, reqMaxTurns int) int {
	if reqMaxTurns > 0 {
		return reqMaxTurns
	}
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if isSubstantiveReverify && cfg.Defaults.ReverifyMaxTurns > 0 {
		return cfg.Defaults.ReverifyMaxTurns
	}
	switch auditType {
	case types.AuditDesignOrPlan:
		if cfg.Defaults.DesignMaxTurns > 0 {
			return cfg.Defaults.DesignMaxTurns
		}
	case types.AuditOptionSelection:
		if cfg.Defaults.OptionSelectionMaxTurns > 0 {
			return cfg.Defaults.OptionSelectionMaxTurns
		}
		return config.DefaultOptionSelectionMaxTurns
	}
	if cfg.Defaults.MaxTurnsPerRound > 0 {
		return cfg.Defaults.MaxTurnsPerRound
	}
	return 20
}

func resolveEffectiveEffort(cfg *config.Config, auditType types.AuditType, isSubstantiveReverify bool, reqEffort, modelDefault string) string {
	if reqEffort != "" {
		return reqEffort
	}
	if cfg == nil {
		return modelDefault
	}
	if isSubstantiveReverify && cfg.Defaults.ReverifyReasoningEffort != "" {
		return cfg.Defaults.ReverifyReasoningEffort
	}
	switch auditType {
	case types.AuditDesignOrPlan:
		if cfg.Defaults.DesignReasoningEffort != "" {
			return cfg.Defaults.DesignReasoningEffort
		}
	case types.AuditOptionSelection:
		if cfg.Defaults.OptionSelectionReasoningEffort != "" {
			return cfg.Defaults.OptionSelectionReasoningEffort
		}
	}
	return modelDefault
}

func baselineEffortForModel(cfg *config.Config, m types.ModelConfig, fallback string) string {
	if cfg != nil {
		for _, cfgM := range cfg.Models {
			if strings.EqualFold(cfgM.Alias, m.Alias) || strings.EqualFold(cfgM.Model, m.Model) {
				return cfgM.ReasoningEffort
			}
		}
	}
	return fallback
}

func applyEffortCopy(m types.ModelConfig, eff string) types.ModelConfig {
	cp := m
	if eff != "" {
		cp.ReasoningEffort = eff
	}
	return cp
}
