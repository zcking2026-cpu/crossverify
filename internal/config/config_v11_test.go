package config

import (
	"math"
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

func TestTriStateAdaptiveProjectReasoningAndBudgetDefaults(t *testing.T) {
	// DefaultConfig retains legacy $0 static-first defaults (nil -> false, budget=0).
	def := DefaultConfig()
	if def.Defaults.AdaptiveProjectReasoning != nil || def.Defaults.EffectiveAdaptiveProjectReasoning() {
		t.Fatalf("DefaultConfig().Defaults.AdaptiveProjectReasoning = %v, want nil / false", def.Defaults.AdaptiveProjectReasoning)
	}
	if def.Defaults.ProjectReasoningBudgetUSD != 0 {
		t.Fatalf("DefaultConfig().Defaults.ProjectReasoningBudgetUSD = %v, want 0", def.Defaults.ProjectReasoningBudgetUSD)
	}

	// DefaultFreshConfig enables adaptive project reasoning with bounded $0.25 default request cap.
	fresh := DefaultFreshConfig()
	if fresh.Defaults.AdaptiveProjectReasoning == nil || !*fresh.Defaults.AdaptiveProjectReasoning || !fresh.Defaults.EffectiveAdaptiveProjectReasoning() {
		t.Fatalf("DefaultFreshConfig().Defaults.AdaptiveProjectReasoning = %v, want *true", fresh.Defaults.AdaptiveProjectReasoning)
	}
	if fresh.Defaults.ProjectReasoningBudgetUSD != DefaultFreshProjectReasoningBudgetUSD || DefaultFreshProjectReasoningBudgetUSD != 0.25 {
		t.Fatalf("DefaultFreshConfig().Defaults.ProjectReasoningBudgetUSD = %v, want 0.25", fresh.Defaults.ProjectReasoningBudgetUSD)
	}

	// Legacy YAML omitting adaptive_project_reasoning decodes to nil -> EffectiveAdaptiveProjectReasoning() == false.
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "legacy_omitted_adaptive.yaml")
	if err := os.WriteFile(legacyPath, []byte("defaults:\n  max_rounds: 3\nmodels: []\n"), 0o600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	raw, err := LoadRaw(legacyPath)
	if err != nil {
		t.Fatalf("LoadRaw legacy: %v", err)
	}
	if raw.Defaults.AdaptiveProjectReasoning != nil {
		t.Fatalf("legacy omitted adaptive_project_reasoning should decode to nil, got %v", *raw.Defaults.AdaptiveProjectReasoning)
	}
	resolved, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if resolved.Defaults.AdaptiveProjectReasoning != nil || resolved.Defaults.EffectiveAdaptiveProjectReasoning() {
		t.Fatalf("resolved legacy adaptive_project_reasoning = %v, want nil / false", resolved.Defaults.AdaptiveProjectReasoning)
	}

	// Explicit false survives YAML round-trip cleanly (unlike plain bool with omitempty).
	explicitFalsePath := filepath.Join(dir, "explicit_false.yaml")
	rawFalse := &RawConfig{
		Defaults: DefaultsConfig{
			AdaptiveProjectReasoning:  BoolPtr(false),
			ProjectReasoningBudgetUSD: 0.40,
		},
	}
	if err := Save(explicitFalsePath, rawFalse); err != nil {
		t.Fatalf("Save explicit false: %v", err)
	}
	reloadedRaw, err := LoadRaw(explicitFalsePath)
	if err != nil {
		t.Fatalf("LoadRaw explicit false: %v", err)
	}
	if reloadedRaw.Defaults.AdaptiveProjectReasoning == nil || *reloadedRaw.Defaults.AdaptiveProjectReasoning {
		t.Fatalf("explicit false lost across YAML round-trip: %v", reloadedRaw.Defaults.AdaptiveProjectReasoning)
	}
	if reloadedRaw.Defaults.ProjectReasoningBudgetUSD != 0.40 {
		t.Fatalf("ProjectReasoningBudgetUSD = %v, want 0.40", reloadedRaw.Defaults.ProjectReasoningBudgetUSD)
	}

	// Validate rejects negative, NaN, and +/-Inf project_reasoning_budget_usd.
	for _, bad := range []float64{-0.01, math.NaN(), math.Inf(1), math.Inf(-1)} {
		c := DefaultFreshConfig()
		c.Defaults.ProjectReasoningBudgetUSD = bad
		if err := Validate(c); err == nil {
			t.Fatalf("Validate(%v) unexpectedly succeeded", bad)
		}
	}
	for _, badYAML := range []string{
		"defaults:\n  project_reasoning_budget_usd: -0.01\n",
		"defaults:\n  project_reasoning_budget_usd: .nan\n",
		"defaults:\n  project_reasoning_budget_usd: .inf\n",
	} {
		p := filepath.Join(dir, "bad_budget.yaml")
		if err := os.WriteFile(p, []byte(badYAML), 0o600); err != nil {
			t.Fatalf("write bad budget YAML: %v", err)
		}
		if _, err := Load(p); err == nil {
			t.Fatalf("Load(%q) unexpectedly succeeded", badYAML)
		}
	}
}

func TestPhase9DeepImproveDefaultAndHumanEvalOperatorStateDir(t *testing.T) {
	// 1. DefaultConfig and DefaultFreshConfig both preserve DeepImproveDefault=false ($0 static-first / opt-in).
	def := DefaultConfig()
	if def.Defaults.DeepImproveDefault || def.Defaults.HumanEvalOperatorStateDir != "" {
		t.Fatalf("DefaultConfig Phase 9 defaults unexpected: deep=%v stateDir=%q", def.Defaults.DeepImproveDefault, def.Defaults.HumanEvalOperatorStateDir)
	}
	fresh := DefaultFreshConfig()
	if fresh.Defaults.DeepImproveDefault || fresh.Defaults.HumanEvalOperatorStateDir != "" {
		t.Fatalf("DefaultFreshConfig Phase 9 defaults unexpected: deep=%v stateDir=%q", fresh.Defaults.DeepImproveDefault, fresh.Defaults.HumanEvalOperatorStateDir)
	}

	// 2. Operator config preserves ${ENV_VAR} in Save/LoadRaw and expands+trims in Resolve without mutating RawConfig.
	dir := t.TempDir()
	wantStateDir := filepath.Join(dir, "operator-human-eval-state")
	t.Setenv("CV_TEST_HUMAN_EVAL_DIR", wantStateDir)

	cfgPath := filepath.Join(dir, "operator-config.yaml")
	rawToSave := &RawConfig{
		Defaults: DefaultsConfig{
			DeepImproveDefault:        true,
			HumanEvalOperatorStateDir: "  ${CV_TEST_HUMAN_EVAL_DIR}  ",
		},
	}
	if err := Save(cfgPath, rawToSave); err != nil {
		t.Fatalf("Save operator config: %v", err)
	}

	rawLoaded, err := LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw operator config: %v", err)
	}
	if !rawLoaded.Defaults.DeepImproveDefault {
		t.Fatalf("LoadRaw lost DeepImproveDefault=true")
	}
	if rawLoaded.Defaults.HumanEvalOperatorStateDir != "  ${CV_TEST_HUMAN_EVAL_DIR}  " {
		t.Fatalf("LoadRaw mutated HumanEvalOperatorStateDir placeholder: got %q", rawLoaded.Defaults.HumanEvalOperatorStateDir)
	}

	resolved, _, err := rawLoaded.Resolve()
	if err != nil {
		t.Fatalf("Resolve operator config: %v", err)
	}
	if !resolved.Defaults.DeepImproveDefault {
		t.Fatalf("Resolve lost DeepImproveDefault=true")
	}
	if resolved.Defaults.HumanEvalOperatorStateDir != wantStateDir {
		t.Fatalf("resolved HumanEvalOperatorStateDir = %q, want %q", resolved.Defaults.HumanEvalOperatorStateDir, wantStateDir)
	}
	// RawConfig must remain unmutated after Resolve.
	if rawLoaded.Defaults.HumanEvalOperatorStateDir != "  ${CV_TEST_HUMAN_EVAL_DIR}  " {
		t.Fatalf("Resolve mutated RawConfig.Defaults.HumanEvalOperatorStateDir: got %q", rawLoaded.Defaults.HumanEvalOperatorStateDir)
	}
}
