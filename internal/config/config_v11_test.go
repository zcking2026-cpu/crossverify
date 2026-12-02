package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV11ConfigOverridesValidationAndLegacyCompat(t *testing.T) {
	dir := t.TempDir()

	// 1. Legacy config with max_turns_per_round: 60 still loads cleanly and populates v1.1 defaults.
	legacyPath := filepath.Join(dir, "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("defaults:\n  max_turns_per_round: 60\nmodels: []\n"), 0o600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	cfg, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("legacy config failed to load: %v", err)
	}
	if DefaultSoftContextBytes != 524288 || DefaultHardContextBytes != 1048576 {
		t.Fatalf("expected default budgets 512KB/1024KB (524288/1048576), got soft=%d hard=%d", DefaultSoftContextBytes, DefaultHardContextBytes)
	}
	if cfg.Defaults.MaxTurnsPerRound != 60 || cfg.Defaults.OptionSelectionMaxTurns != DefaultOptionSelectionMaxTurns || cfg.Defaults.SoftContextBytes != 524288 || cfg.Defaults.HardContextBytes != 1048576 {
		t.Fatalf("unexpected defaults: %+v", cfg.Defaults)
	}

	// 2. Valid v1.1 scene/reverify overrides load and normalize effort case.
	validPath := filepath.Join(dir, "valid.yaml")
	validYAML := `defaults:
  design_max_turns: 14
  option_selection_max_turns: 10
  reverify_max_turns: 12
  design_reasoning_effort: MEDIUM
  option_selection_reasoning_effort: Low
  reverify_reasoning_effort: none
  soft_context_bytes: 131072
  hard_context_bytes: 393216
models: []
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write valid: %v", err)
	}
	cfg, err = Load(validPath)
	if err != nil {
		t.Fatalf("valid v1.1 config failed: %v", err)
	}
	if cfg.Defaults.DesignReasoningEffort != "medium" || cfg.Defaults.OptionSelectionReasoningEffort != "low" || cfg.Defaults.ReverifyReasoningEffort != "none" ||
		cfg.Defaults.SoftContextBytes != 131072 || cfg.Defaults.HardContextBytes != 393216 {
		t.Fatalf("unexpected normalized efforts or explicit context budgets: %+v", cfg.Defaults)
	}

	// 3. Out-of-range new turn override (<4 or >40) rejected.
	for _, bad := range []string{
		"defaults:\n  design_max_turns: 2\n",
		"defaults:\n  reverify_max_turns: 50\n",
		"defaults:\n  option_selection_max_turns: -1\n",
		"defaults:\n  design_reasoning_effort: ultra\n",
		"defaults:\n  soft_context_bytes: 200000\n  hard_context_bytes: 100000\n",
	} {
		p := filepath.Join(dir, "bad.yaml")
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if _, err := Load(p); err == nil {
			t.Fatalf("expected error for invalid config %q", bad)
		}
	}

	// 4. F-010: Setting ONLY hard_context_bytes below default soft_context_bytes preserves explicit hard cap
	// and clamps soft_context_bytes down instead of silently doubling hard_context_bytes.
	hardOnlyPath := filepath.Join(dir, "hard_only.yaml")
	if err := os.WriteFile(hardOnlyPath, []byte("defaults:\n  hard_context_bytes: 131072\nmodels: []\n"), 0o600); err != nil {
		t.Fatalf("write hard_only: %v", err)
	}
	cfgHard, err := Load(hardOnlyPath)
	if err != nil {
		t.Fatalf("hard-only config failed to load: %v", err)
	}
	if cfgHard.Defaults.HardContextBytes != 131072 || cfgHard.Defaults.SoftContextBytes != 65536 {
		t.Fatalf("expected HardContextBytes=131072 SoftContextBytes=65536, got hard=%d soft=%d",
			cfgHard.Defaults.HardContextBytes, cfgHard.Defaults.SoftContextBytes)
	}

	// 5. F-007: Legacy model baseline reasoning_effort outside the new v1.1 override enum still loads cleanly
	// (trimmed), while the same value on a new override key (defaults.design_reasoning_effort) is still rejected.
	legacyEffortPath := filepath.Join(dir, "legacy_effort.yaml")
	legacyEffortYAML := `models:
  - alias: legacy-m
    family: openai
    engine: magpie-api
    model: legacy-model
    api_format: openai_responses
    reasoning_effort: " minimal "
`
	if err := os.WriteFile(legacyEffortPath, []byte(legacyEffortYAML), 0o600); err != nil {
		t.Fatalf("write legacy_effort: %v", err)
	}
	cfgLegacyEff, err := Load(legacyEffortPath)
	if err != nil {
		t.Fatalf("F-007: legacy provider-specific model reasoning_effort must still load cleanly: %v", err)
	}
	if len(cfgLegacyEff.Models) != 1 || cfgLegacyEff.Models[0].ReasoningEffort != "minimal" {
		t.Fatalf("F-007: expected trimmed legacy baseline reasoning_effort \"minimal\", got %+v", cfgLegacyEff.Models)
	}
	badOverridePath := filepath.Join(dir, "bad_override_effort.yaml")
	_ = os.WriteFile(badOverridePath, []byte("defaults:\n  design_reasoning_effort: minimal\n"), 0o600)
	if _, err := Load(badOverridePath); err == nil {
		t.Fatalf("F-007: invalid override key defaults.design_reasoning_effort=minimal must still be rejected")
	}
}
