package config

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

func TestPhase10AutoReviewConfigDefaultsValidationAndRoundTrip(t *testing.T) {
	// 1. DefaultAutoReviewConfig and legacy omitted YAML preserve Enabled=nil -> false.
	defAR := DefaultAutoReviewConfig()
	if defAR.Enabled != nil || defAR.EffectiveAutoReviewEnabled() {
		t.Fatalf("DefaultAutoReviewConfig().Enabled = %v, want nil / false", defAR.Enabled)
	}
	if defAR.EffectiveDebounceSeconds() != 15 ||
		defAR.MinChangedLines != 10 ||
		defAR.MaxReviewers != 2 ||
		defAR.MaxDiffBytes != 49152 ||
		defAR.MaxBudgetUSDPerReview != 0.15 ||
		defAR.EffectiveHookWaitSeconds() != 8 ||
		defAR.MaxConcurrentWorkspaces != 3 {
		t.Fatalf("unexpected DefaultAutoReviewConfig: %+v", defAR)
	}

	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "legacy_no_autoreview.yaml")
	if err := os.WriteFile(legacyPath, []byte("defaults:\n  max_rounds: 3\n"), 0o600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	legacyCfg, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if legacyCfg.AutoReview.Enabled != nil || legacyCfg.AutoReview.EffectiveAutoReviewEnabled() {
		t.Fatalf("omitted auto_review.enabled must decode nil/false, got %+v", legacyCfg.AutoReview)
	}
	resolvedAR := legacyCfg.AutoReview.ResolveAutoReviewConfig()
	if resolvedAR.EffectiveAutoReviewEnabled() ||
		resolvedAR.EffectiveDebounceSeconds() != 15 ||
		resolvedAR.MinChangedLines != 10 ||
		resolvedAR.MaxReviewers != 2 ||
		resolvedAR.MaxDiffBytes != 49152 ||
		resolvedAR.MaxBudgetUSDPerReview != 0.15 ||
		resolvedAR.EffectiveHookWaitSeconds() != 8 ||
		resolvedAR.MaxConcurrentWorkspaces != 3 {
		t.Fatalf("unexpected ResolveAutoReviewConfig defaults: %+v", resolvedAR)
	}

	// 2. Explicit false and explicit 0 for pointer fields survive Save -> LoadRaw -> Resolve -> ResolveAutoReviewConfig.
	explicitPath := filepath.Join(dir, "explicit_autoreview.yaml")
	rawOrig := &RawConfig{
		AutoReview: AutoReviewConfig{
			Enabled:                 BoolPtr(false),
			DebounceSeconds:         IntPtr(0),
			MinChangedLines:         5,
			MaxReviewers:            1,
			MaxDiffBytes:            8192,
			MaxBudgetUSDPerReview:   0.25,
			HookWaitSeconds:         IntPtr(0),
			ExcludeGlobs:            []string{"  vendor/** ", "dist/"},
			MaxConcurrentWorkspaces: 4,
		},
	}
	if err := Save(explicitPath, rawOrig); err != nil {
		t.Fatalf("Save explicit auto_review: %v", err)
	}
	rawLoaded, err := LoadRaw(explicitPath)
	if err != nil {
		t.Fatalf("LoadRaw explicit auto_review: %v", err)
	}
	cfgLoaded, _, err := rawLoaded.Resolve()
	if err != nil {
		t.Fatalf("Resolve explicit auto_review: %v", err)
	}
	if cfgLoaded.AutoReview.Enabled == nil || *cfgLoaded.AutoReview.Enabled ||
		cfgLoaded.AutoReview.DebounceSeconds == nil || *cfgLoaded.AutoReview.DebounceSeconds != 0 ||
		cfgLoaded.AutoReview.HookWaitSeconds == nil || *cfgLoaded.AutoReview.HookWaitSeconds != 0 ||
		!reflect.DeepEqual(cfgLoaded.AutoReview.ExcludeGlobs, []string{"vendor/**", "dist/"}) {
		t.Fatalf("unexpected resolved explicit auto_review: %+v", cfgLoaded.AutoReview)
	}
	effAR := cfgLoaded.AutoReview.ResolveAutoReviewConfig()
	if effAR.EffectiveAutoReviewEnabled() ||
		effAR.EffectiveDebounceSeconds() != 0 ||
		effAR.EffectiveHookWaitSeconds() != 0 ||
		effAR.MinChangedLines != 5 ||
		effAR.MaxReviewers != 1 ||
		effAR.MaxDiffBytes != 8192 ||
		effAR.MaxBudgetUSDPerReview != 0.25 ||
		effAR.MaxConcurrentWorkspaces != 4 {
		t.Fatalf("ResolveAutoReviewConfig clobbered explicit overrides: %+v", effAR)
	}

	// Verify deep-clone isolation from RawConfig.
	*cfgLoaded.AutoReview.Enabled = true
	*cfgLoaded.AutoReview.DebounceSeconds = 99
	*cfgLoaded.AutoReview.HookWaitSeconds = 20
	cfgLoaded.AutoReview.ExcludeGlobs[0] = "mut/**"
	if *rawLoaded.AutoReview.Enabled ||
		*rawLoaded.AutoReview.DebounceSeconds != 0 ||
		*rawLoaded.AutoReview.HookWaitSeconds != 0 ||
		rawLoaded.AutoReview.ExcludeGlobs[0] != "  vendor/** " {
		t.Fatalf("mutating resolved AutoReview mutated RawConfig: %+v", rawLoaded.AutoReview)
	}

	// 3. Strict YAML unknown key rejection on auto_review.
	for _, tc := range []struct {
		name    string
		content string
		wantErr string
	}{
		{"misspelled_key", "auto_review:\n  enable: true\n", `unknown configuration key "enable"`},
		{"scalar_node", "auto_review: true\n", "expected a YAML mapping"},
		{"merge_unknown", "x: &bad\n  max_reviewer: 2\nauto_review:\n  <<: *bad\n", `unknown configuration key "max_reviewer"`},
	} {
		p := filepath.Join(dir, "ar_"+tc.name+".yaml")
		if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
			t.Fatalf("write %s: %v", tc.name, err)
		}
		if _, err := LoadRaw(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("LoadRaw(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
		}
	}

	// 4. Bounds validation for every AutoReviewConfig field.
	badARs := []struct {
		name string
		ar   AutoReviewConfig
	}{
		{"debounce_negative", AutoReviewConfig{DebounceSeconds: IntPtr(-1)}},
		{"debounce_too_high", AutoReviewConfig{DebounceSeconds: IntPtr(301)}},
		{"min_lines_negative", AutoReviewConfig{MinChangedLines: -5}},
		{"min_lines_too_high", AutoReviewConfig{MinChangedLines: 10001}},
		{"max_reviewers_negative", AutoReviewConfig{MaxReviewers: -1}},
		{"max_reviewers_too_high", AutoReviewConfig{MaxReviewers: 3}},
		{"max_diff_too_low", AutoReviewConfig{MaxDiffBytes: 4095}},
		{"max_diff_too_high", AutoReviewConfig{MaxDiffBytes: 131073}},
		{"budget_negative", AutoReviewConfig{MaxBudgetUSDPerReview: -0.01}},
		{"budget_too_high", AutoReviewConfig{MaxBudgetUSDPerReview: 10.01}},
		{"budget_nan", AutoReviewConfig{MaxBudgetUSDPerReview: math.NaN()}},
		{"budget_inf", AutoReviewConfig{MaxBudgetUSDPerReview: math.Inf(1)}},
		{"hook_wait_negative", AutoReviewConfig{HookWaitSeconds: IntPtr(-1)}},
		{"hook_wait_too_high", AutoReviewConfig{HookWaitSeconds: IntPtr(31)}},
		{"max_concurrent_negative", AutoReviewConfig{MaxConcurrentWorkspaces: -1}},
		{"max_concurrent_too_high", AutoReviewConfig{MaxConcurrentWorkspaces: 9}},
		{"exclude_empty", AutoReviewConfig{ExcludeGlobs: []string{"  "}}},
		{"exclude_traversal", AutoReviewConfig{ExcludeGlobs: []string{"../out"}}},
		{"exclude_abs", AutoReviewConfig{ExcludeGlobs: []string{"/etc/**"}}},
		{"exclude_bad_glob", AutoReviewConfig{ExcludeGlobs: []string{"dist/["}}},
	}
	for _, tc := range badARs {
		if err := ValidateAutoReview(&tc.ar); err == nil {
			t.Fatalf("ValidateAutoReview(%s): expected error, got nil", tc.name)
		}
		cfg := DefaultConfig()
		cfg.AutoReview = tc.ar
		if err := Validate(cfg); err == nil {
			t.Fatalf("Validate(AutoReview %s): expected error, got nil", tc.name)
		}
	}
}
