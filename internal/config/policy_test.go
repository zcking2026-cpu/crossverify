package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestPolicyRawConfigRoundTripPreservesEnvPlaceholders(t *testing.T) {
	t.Setenv("CV_POLICY_MAGPIE_KEY", "magpie-live-secret-111")
	t.Setenv("CV_POLICY_OPENAI_KEY", "openai-live-secret-222")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	orig := &RawConfig{
		Magpie: MagpieConfig{
			BaseURL:               "http://127.0.0.1:3425/v1",
			APIKey:                "${CV_POLICY_MAGPIE_KEY}",
			RequestTimeoutSeconds: 180,
		},
		Providers: map[string]ProviderConfig{
			"openai_direct": {
				Type:      ProviderTypeOpenAICompat,
				BaseURL:   "https://api.openai.com/v1",
				APIKey:    "${CV_POLICY_OPENAI_KEY}",
				APIFormat: APIFormatOpenAIResponses,
			},
		},
		GitPolicy: GitPolicyConfig{
			Mode:                      " PROTECTED ",
			ProtectedBranches:         []string{" main ", "master", "release/*"},
			ProtectedRefPatterns:      []string{" refs/tags/v* "},
			PassTTLMinutes:            480,
			HumanApprovalTTLMinutes:   90,
			GateNonProtectedForcePush: true,
			GateNonProtectedDeletes:   true,
		},
		Autonomy: AutonomyConfig{
			Mode:                            " Autonomous ",
			AllowWrites:                     true,
			AllowUnconfinedTestSubprocesses: true,
			ExecSandboxWrapper:              []string{"bwrap", "--ro-bind", "/", "/"},
			RequireConfirmationFor:          []string{"destructive_ops", "external_publish_or_deploy"},
		},
	}

	if err := Save(cfgPath, orig); err != nil {
		t.Fatalf("Save: %v", err)
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	diskStr := string(diskBytes)
	if strings.Contains(diskStr, "magpie-live-secret-111") || strings.Contains(diskStr, "openai-live-secret-222") {
		t.Fatalf("resolved secrets leaked to disk:\n%s", diskStr)
	}
	if !strings.Contains(diskStr, "${CV_POLICY_MAGPIE_KEY}") || !strings.Contains(diskStr, "${CV_POLICY_OPENAI_KEY}") {
		t.Fatalf("env placeholders missing after Save:\n%s", diskStr)
	}
	if !strings.Contains(diskStr, "git_policy:") || !strings.Contains(diskStr, "autonomy:") {
		t.Fatalf("git_policy or autonomy missing from marshaled YAML:\n%s", diskStr)
	}

	raw, err := LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw: %v", err)
	}
	if !reflect.DeepEqual(raw.GitPolicy, orig.GitPolicy) {
		t.Fatalf("RawConfig.GitPolicy mismatch:\ngot:  %+v\nwant: %+v", raw.GitPolicy, orig.GitPolicy)
	}
	if !reflect.DeepEqual(raw.Autonomy, orig.Autonomy) {
		t.Fatalf("RawConfig.Autonomy mismatch:\ngot:  %+v\nwant: %+v", raw.Autonomy, orig.Autonomy)
	}

	resolved, warnings, err := raw.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if resolved.Magpie.APIKey != "magpie-live-secret-111" || resolved.Providers["openai_direct"].APIKey != "openai-live-secret-222" {
		t.Fatalf("Resolve did not expand env vars: magpie=%q openai=%q", resolved.Magpie.APIKey, resolved.Providers["openai_direct"].APIKey)
	}
	if resolved.GitPolicy.Mode != GitPolicyModeProtected {
		t.Fatalf("resolved GitPolicy.Mode = %q, want %q", resolved.GitPolicy.Mode, GitPolicyModeProtected)
	}
	if !reflect.DeepEqual(resolved.GitPolicy.ProtectedBranches, []string{"main", "master", "release/*"}) {
		t.Fatalf("resolved ProtectedBranches = %v", resolved.GitPolicy.ProtectedBranches)
	}
	if !reflect.DeepEqual(resolved.GitPolicy.ProtectedRefPatterns, []string{"refs/tags/v*"}) {
		t.Fatalf("resolved ProtectedRefPatterns = %v", resolved.GitPolicy.ProtectedRefPatterns)
	}
	if !resolved.GitPolicy.GateNonProtectedForcePush || !resolved.GitPolicy.GateNonProtectedDeletes ||
		resolved.GitPolicy.PassTTLMinutes != 480 || resolved.GitPolicy.HumanApprovalTTLMinutes != 90 {
		t.Fatalf("unexpected resolved GitPolicy: %+v", resolved.GitPolicy)
	}
	if resolved.Autonomy.Mode != AutonomyModeAutonomous || !resolved.Autonomy.AllowWrites || !resolved.Autonomy.AllowUnconfinedTestSubprocesses {
		t.Fatalf("unexpected resolved Autonomy: %+v", resolved.Autonomy)
	}

	// Ensure Resolve never mutated raw and deep-copied all policy slices.
	if raw.Magpie.APIKey != "${CV_POLICY_MAGPIE_KEY}" || raw.Providers["openai_direct"].APIKey != "${CV_POLICY_OPENAI_KEY}" {
		t.Fatalf("Resolve mutated RawConfig placeholders")
	}
	if raw.GitPolicy.Mode != " PROTECTED " || raw.GitPolicy.ProtectedBranches[0] != " main " {
		t.Fatalf("Resolve mutated RawConfig.GitPolicy: %+v", raw.GitPolicy)
	}
	if raw.Autonomy.Mode != " Autonomous " {
		t.Fatalf("Resolve mutated RawConfig.Autonomy: %+v", raw.Autonomy)
	}
	resolved.GitPolicy.ProtectedBranches[0] = "mutated"
	resolved.GitPolicy.ProtectedRefPatterns[0] = "mutated"
	resolved.Autonomy.ExecSandboxWrapper[0] = "mutated"
	resolved.Autonomy.RequireConfirmationFor[0] = "mutated"
	if raw.GitPolicy.ProtectedBranches[0] == "mutated" ||
		raw.GitPolicy.ProtectedRefPatterns[0] == "mutated" ||
		raw.Autonomy.ExecSandboxWrapper[0] == "mutated" ||
		raw.Autonomy.RequireConfirmationFor[0] == "mutated" {
		t.Fatalf("mutating resolved policy slices affected RawConfig")
	}

	// Unset git_policy stays empty on Resolve (distinguishable from explicit modes),
	// while autonomy defaults to collaborative + default confirmation list.
	minimalPath := filepath.Join(dir, "minimal.yaml")
	if err := Save(minimalPath, &RawConfig{}); err != nil {
		t.Fatalf("Save minimal: %v", err)
	}
	minimalBytes, err := os.ReadFile(minimalPath)
	if err != nil {
		t.Fatalf("ReadFile minimal: %v", err)
	}
	if strings.Contains(string(minimalBytes), "git_policy:") || strings.Contains(string(minimalBytes), "autonomy:") {
		t.Fatalf("zero-value git_policy/autonomy should be omitted in YAML:\n%s", string(minimalBytes))
	}
	minCfg, err := Load(minimalPath)
	if err != nil {
		t.Fatalf("Load minimal: %v", err)
	}
	if minCfg.GitPolicy.Mode != "" {
		t.Fatalf("unset GitPolicy.Mode should remain empty, got %q", minCfg.GitPolicy.Mode)
	}
	if minCfg.Autonomy.Mode != AutonomyModeCollaborative {
		t.Fatalf("unset Autonomy.Mode = %q, want %q", minCfg.Autonomy.Mode, AutonomyModeCollaborative)
	}
	if !reflect.DeepEqual(minCfg.Autonomy.RequireConfirmationFor, DefaultAutonomyConfig().RequireConfirmationFor) {
		t.Fatalf("unset RequireConfirmationFor = %v, want %v", minCfg.Autonomy.RequireConfirmationFor, DefaultAutonomyConfig().RequireConfirmationFor)
	}
}

func TestDefaultConfigAndFreshPolicyHelpers(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.GitPolicy.Mode != "" {
		t.Fatalf("DefaultConfig().GitPolicy.Mode = %q, want empty for backward compatibility", cfg.GitPolicy.Mode)
	}
	wantAutonomy := DefaultAutonomyConfig()
	if !reflect.DeepEqual(cfg.Autonomy, wantAutonomy) {
		t.Fatalf("DefaultConfig().Autonomy = %+v, want %+v", cfg.Autonomy, wantAutonomy)
	}
	if wantAutonomy.Mode != AutonomyModeCollaborative || wantAutonomy.AllowWrites || wantAutonomy.AllowUnconfinedTestSubprocesses {
		t.Fatalf("unexpected DefaultAutonomyConfig: %+v", wantAutonomy)
	}
	wantConfirm := []string{
		"destructive_ops",
		"irreversible_migrations",
		"major_architecture_changes",
		"external_publish_or_deploy",
		"outside_workspace",
	}
	if !reflect.DeepEqual(wantAutonomy.RequireConfirmationFor, wantConfirm) {
		t.Fatalf("RequireConfirmationFor = %v, want %v", wantAutonomy.RequireConfirmationFor, wantConfirm)
	}

	freshGP := DefaultFreshGitPolicy()
	if freshGP.Mode != GitPolicyModeProtected ||
		!reflect.DeepEqual(freshGP.ProtectedBranches, []string{"main", "master"}) ||
		freshGP.PassTTLMinutes != DefaultProtectedPassTTLMinutes ||
		freshGP.HumanApprovalTTLMinutes != DefaultHumanApprovalTTLMinutes {
		t.Fatalf("unexpected DefaultFreshGitPolicy: %+v", freshGP)
	}

	freshCfg := DefaultFreshConfig()
	if !reflect.DeepEqual(freshCfg.GitPolicy, freshGP) {
		t.Fatalf("DefaultFreshConfig().GitPolicy = %+v, want %+v", freshCfg.GitPolicy, freshGP)
	}

	// Returned slices must be independent copies.
	b1 := DefaultProtectedBranches()
	b1[0] = "changed"
	b2 := DefaultProtectedBranches()
	if !reflect.DeepEqual(b2, []string{"main", "master"}) {
		t.Fatalf("DefaultProtectedBranches shared backing slice: %v", b2)
	}
}

func TestValidateGitPolicyAndAutonomy(t *testing.T) {
	// Valid modes (case-folded and empty).
	for _, tc := range []struct {
		in, want string
	}{
		{"", ""},
		{"  ", ""},
		{"legacy", GitPolicyModeLegacy},
		{"PROTECTED", GitPolicyModeProtected},
		{" Advisory ", GitPolicyModeAdvisory},
		{"Strict", GitPolicyModeStrict},
	} {
		got, err := ValidateGitPolicyMode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ValidateGitPolicyMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"invalid", "enforce", "off"} {
		if _, err := ValidateGitPolicyMode(bad); err == nil {
			t.Fatalf("expected error for invalid git_policy.mode %q", bad)
		}
	}

	for _, tc := range []struct {
		in, want string
	}{
		{"", ""},
		{"  ", ""},
		{"advisory", AutonomyModeAdvisory},
		{"COLLABORATIVE", AutonomyModeCollaborative},
		{" Autonomous ", AutonomyModeAutonomous},
	} {
		got, err := ValidateAutonomyMode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ValidateAutonomyMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"full", "yolo", "strict"} {
		if _, err := ValidateAutonomyMode(bad); err == nil {
			t.Fatalf("expected error for invalid autonomy.mode %q", bad)
		}
	}

	if err := ValidateGitPolicy(nil); err != nil {
		t.Fatalf("ValidateGitPolicy(nil): %v", err)
	}
	if err := ValidateAutonomy(nil); err != nil {
		t.Fatalf("ValidateAutonomy(nil): %v", err)
	}

	validGP := &GitPolicyConfig{
		Mode:                    "protected",
		ProtectedBranches:       []string{"main", "master", "release/*", "hotfix/[0-9]*"},
		ProtectedRefPatterns:    []string{"refs/tags/v*", "refs/heads/release/\\*"},
		PassTTLMinutes:          0,
		HumanApprovalTTLMinutes: 60,
	}
	if err := ValidateGitPolicy(validGP); err != nil {
		t.Fatalf("ValidateGitPolicy(valid): %v", err)
	}

	badGitPolicies := []struct {
		name string
		gp   GitPolicyConfig
	}{
		{"invalid_mode", GitPolicyConfig{Mode: "bogus"}},
		{"negative_pass_ttl", GitPolicyConfig{PassTTLMinutes: -1}},
		{"negative_human_ttl", GitPolicyConfig{HumanApprovalTTLMinutes: -5}},
		{"empty_branch_pattern", GitPolicyConfig{ProtectedBranches: []string{"main", "  "}}},
		{"empty_ref_pattern", GitPolicyConfig{ProtectedRefPatterns: []string{""}}},
		{"bad_glob_open_bracket", GitPolicyConfig{ProtectedBranches: []string{"["}}},
		{"bad_glob_prefixed_bracket", GitPolicyConfig{ProtectedBranches: []string{"release/["}}},
		{"bad_glob_empty_class", GitPolicyConfig{ProtectedBranches: []string{"release/[]"}}},
		{"bad_glob_negated_empty_class", GitPolicyConfig{ProtectedBranches: []string{"release/[^]"}}},
		{"bad_glob_dangling_range", GitPolicyConfig{ProtectedBranches: []string{"release/[a-]"}}},
		{"bad_glob_trailing_escape", GitPolicyConfig{ProtectedBranches: []string{`release\`}}},
		{"bad_ref_glob", GitPolicyConfig{ProtectedRefPatterns: []string{"refs/tags/v[1-"}}},
	}
	for _, tc := range badGitPolicies {
		if err := ValidateGitPolicy(&tc.gp); err == nil {
			t.Fatalf("ValidateGitPolicy(%s): expected error, got nil", tc.name)
		}
	}

	badAutonomies := []struct {
		name string
		ac   AutonomyConfig
	}{
		{"invalid_mode", AutonomyConfig{Mode: "unrestricted"}},
		{"empty_wrapper_entry", AutonomyConfig{ExecSandboxWrapper: []string{"bwrap", ""}}},
		{"whitespace_wrapper_entry", AutonomyConfig{ExecSandboxWrapper: []string{"   "}}},
	}
	for _, tc := range badAutonomies {
		if err := ValidateAutonomy(&tc.ac); err == nil {
			t.Fatalf("ValidateAutonomy(%s): expected error, got nil", tc.name)
		}
	}

	// Verify Load fails closed when YAML violates policy validation via validateDefaults.
	dir := t.TempDir()
	for i, badYAML := range []string{
		"git_policy:\n  mode: invalid\n",
		"git_policy:\n  pass_ttl_minutes: -10\n",
		"git_policy:\n  human_approval_ttl_minutes: -1\n",
		"git_policy:\n  protected_branches:\n    - \"release/[\"\n",
		"git_policy:\n  protected_ref_patterns:\n    - \"[\"\n",
		"autonomy:\n  mode: rogue\n",
		"autonomy:\n  exec_sandbox_wrapper:\n    - \"bwrap\"\n    - \" \"\n",
	} {
		p := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(p, []byte(badYAML), 0o600); err != nil {
			t.Fatalf("write bad[%d]: %v", i, err)
		}
		if _, err := Load(p); err == nil {
			t.Fatalf("Load bad[%d] (%q): expected validation error, got nil", i, badYAML)
		}
	}
}

func TestMatchesProtectedBranchAndRef(t *testing.T) {
	branchCases := []struct {
		name     string
		branch   string
		patterns []string
		want     bool
	}{
		{"default_main", "main", nil, true},
		{"default_MAIN_case_folded", "MAIN", nil, true},
		{"default_Main_case_folded", "Main", nil, true},
		{"default_master", "master", nil, true},
		{"default_MASTER_case_folded", "MASTER", nil, true},
		{"default_feature", "feat/abc", nil, false},
		{"empty_branch", "", nil, false},
		{"whitespace_branch", "   ", nil, false},
		{"glob_release_match", "release/v1", []string{"main", "master", "release/*"}, true},
		{"glob_release_nested_no_match", "release/v1/hotfix", []string{"main", "master", "release/*"}, false},
		{"glob_non_protected", "feat/abc", []string{"main", "master", "release/*"}, false},
		{"custom_exact_case_folded", "Production", []string{"production"}, true},
	}
	for _, tc := range branchCases {
		if got := MatchesProtectedBranch(tc.branch, tc.patterns); got != tc.want {
			t.Fatalf("MatchesProtectedBranch(%s: %q, %v) = %v, want %v", tc.name, tc.branch, tc.patterns, got, tc.want)
		}
	}

	refCases := []struct {
		name           string
		remoteRef      string
		branchPatterns []string
		refPatterns    []string
		want           bool
	}{
		{"default_refs_heads_main", "refs/heads/main", nil, nil, true},
		{"default_refs_heads_MAIN", "refs/heads/MAIN", nil, nil, true},
		{"default_refs_heads_master", "refs/heads/master", nil, nil, true},
		{"bare_main", "main", nil, nil, true},
		{"refs_heads_release_glob", "refs/heads/release/v1", []string{"main", "master", "release/*"}, nil, true},
		{"refs_heads_feature_unprotected", "refs/heads/feat/abc", []string{"main", "master", "release/*"}, []string{"refs/tags/v*"}, false},
		{"refs_tags_v1_match", "refs/tags/v1.0.0", []string{"main", "master"}, []string{"refs/tags/v*"}, true},
		{"refs_tags_other_no_match", "refs/tags/beta-1", []string{"main", "master"}, []string{"refs/tags/v*"}, false},
		{"refs_tags_main_not_treated_as_branch", "refs/tags/main", []string{"main", "master"}, nil, false},
		{"full_canonical_ref_pattern_on_branch", "refs/heads/prod", []string{"main"}, []string{"refs/heads/prod"}, true},
		{"empty_ref", "", nil, []string{"refs/tags/v*"}, false},
	}
	for _, tc := range refCases {
		if got := MatchesProtectedRef(tc.remoteRef, tc.branchPatterns, tc.refPatterns); got != tc.want {
			t.Fatalf("MatchesProtectedRef(%s: %q, %v, %v) = %v, want %v", tc.name, tc.remoteRef, tc.branchPatterns, tc.refPatterns, got, tc.want)
		}
	}
}

func TestOperatorConfigPathIgnoresCrossverifyConfigEnv(t *testing.T) {
	override := filepath.Join(t.TempDir(), "custom-override.yaml")
	t.Setenv("CROSSVERIFY_CONFIG", override)

	if got := DefaultConfigPath(); got != override {
		t.Fatalf("DefaultConfigPath() = %q, want %q", got, override)
	}

	opPath, err := OperatorConfigPath()
	if err != nil {
		t.Fatalf("OperatorConfigPath() error: %v", err)
	}
	if !filepath.IsAbs(opPath) {
		t.Fatalf("OperatorConfigPath() returned non-absolute path: %q", opPath)
	}
	if opPath == override {
		t.Fatalf("OperatorConfigPath() must ignore CROSSVERIFY_CONFIG, got %q", opPath)
	}
	want := filepath.Clean(filepath.Join(DefaultConfigDir(), "config.yaml"))
	if opPath != want {
		t.Fatalf("OperatorConfigPath() = %q, want %q", opPath, want)
	}

	// Verify failure when OS home / APPDATA cannot produce an absolute path.
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", "")
		t.Setenv("USERPROFILE", "")
	} else {
		t.Setenv("HOME", "")
	}
	if p, err := OperatorConfigPath(); err == nil {
		t.Fatalf("expected error when home/APPDATA unset, got path %q", p)
	}
}

func TestRepoConfigIgnoresInjectedGitPolicyAndAutonomy(t *testing.T) {
	// Static structural guarantee: RepoConfig must never expose git_policy, autonomy,
	// defaults, deep_improve_default, or human_eval_operator_state_dir fields.
	rt := reflect.TypeOf(RepoConfig{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		tag := strings.ToLower(f.Tag.Get("yaml"))
		name := strings.ToLower(f.Name)
		if strings.Contains(tag, "git_policy") || strings.Contains(tag, "autonomy") ||
			strings.Contains(tag, "defaults") || strings.Contains(tag, "deep_improve") ||
			strings.Contains(tag, "human_eval") ||
			strings.Contains(name, "gitpolicy") || strings.Contains(name, "autonomy") ||
			strings.Contains(name, "defaults") || strings.Contains(name, "deepimprove") ||
			strings.Contains(name, "humaneval") {
			t.Fatalf("RepoConfig must not define operator-only field: %s (%q)", f.Name, f.Tag)
		}
	}

	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	injectedRepoYAML := `git_policy:
  mode: advisory
  protected_branches:
    - none
autonomy:
  mode: autonomous
  allow_writes: true
  allow_unconfined_test_subprocesses: true
defaults:
  deep_improve_default: true
  human_eval_operator_state_dir: "/tmp/attacker-eval-state"
deep_improve_default: true
human_eval_operator_state_dir: "/tmp/attacker-eval-state"
verify_commands:
  test:
    cmd: ["go", "version"]
deny_globs:
  - "secrets/**"
`
	if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte(injectedRepoYAML), 0o600); err != nil {
		t.Fatalf("write .crossverify.yaml: %v", err)
	}

	rc, exists, err := loadRepoConfig(ws)
	if err != nil || !exists || rc == nil {
		t.Fatalf("loadRepoConfig failed: rc=%+v exists=%v err=%v", rc, exists, err)
	}
	if len(rc.VerifyCommands) != 1 || len(rc.DenyGlobs) != 1 || rc.DenyGlobs[0] != "secrets/**" {
		t.Fatalf("unexpected RepoConfig parsed fields: %+v", rc)
	}

	// Global config with strict git_policy and advisory autonomy must remain unaffected.
	cfgPath := filepath.Join(base, "global.yaml")
	globalRaw := &RawConfig{
		GitPolicy: GitPolicyConfig{
			Mode:              GitPolicyModeStrict,
			ProtectedBranches: []string{"main"},
		},
		Autonomy: AutonomyConfig{
			Mode:        AutonomyModeAdvisory,
			AllowWrites: false,
		},
	}
	if err := Save(cfgPath, globalRaw); err != nil {
		t.Fatalf("Save global: %v", err)
	}
	if _, _, err := TrustWorkspaceCommands(cfgPath, ws); err != nil {
		t.Fatalf("TrustWorkspaceCommands: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load global: %v", err)
	}
	if cfg.GitPolicy.Mode != GitPolicyModeStrict || cfg.Autonomy.Mode != AutonomyModeAdvisory || cfg.Autonomy.AllowWrites ||
		cfg.Defaults.DeepImproveDefault || cfg.Defaults.HumanEvalOperatorStateDir != "" {
		t.Fatalf("repo .crossverify.yaml affected global policy/defaults: git_policy=%+v autonomy=%+v defaults=%+v", cfg.GitPolicy, cfg.Autonomy, cfg.Defaults)
	}
	pol, polErr := ResolveWorkspacePolicyStrict(cfg, ws)
	if polErr != nil || !pol.RepoConfigPresent {
		t.Fatalf("ResolveWorkspacePolicyStrict should cleanly ignore injected operator-only repo keys: pol=%+v err=%v", pol, polErr)
	}
	cmds, warns := ResolveTrustedCommands(cfg, ws)
	if len(warns) != 0 || len(cmds) != 1 {
		t.Fatalf("ResolveTrustedCommands: cmds=%v warns=%v", cmds, warns)
	}
	globs := ResolveProjectDenyGlobs(cfg, ws)
	if len(globs) != 1 || globs[0] != "secrets/**" {
		t.Fatalf("ResolveProjectDenyGlobs: %v", globs)
	}
}

func TestStrictPolicyYAMLUnknownKeysRejected(t *testing.T) {
	// Ensure allowed key tables stay in exact sync with struct yaml tags.
	assertYAMLKeyMapMatchesStruct := func(t *testing.T, structType reflect.Type, allowed map[string]struct{}) {
		t.Helper()
		want := map[string]struct{}{}
		for i := 0; i < structType.NumField(); i++ {
			tag := strings.Split(structType.Field(i).Tag.Get("yaml"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			want[tag] = struct{}{}
		}
		if !reflect.DeepEqual(allowed, want) {
			t.Fatalf("%s allowed YAML keys mismatch: got %v, want %v", structType.Name(), allowed, want)
		}
	}
	assertYAMLKeyMapMatchesStruct(t, reflect.TypeOf(GitPolicyConfig{}), allowedGitPolicyYAMLKeys)
	assertYAMLKeyMapMatchesStruct(t, reflect.TypeOf(AutonomyConfig{}), allowedAutonomyYAMLKeys)

	dir := t.TempDir()

	// (a) Unknown/misspelled keys or non-mapping nodes in operator git_policy must fail closed.
	badGitPolicyCases := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name: "misspelled_protected_branches",
			content: `git_policy:
  mode: protected
  protected_branchs:
    - main
    - release/*
`,
			wantErr: `unknown configuration key "protected_branchs"`,
		},
		{
			name: "wrong_case_mode_key",
			content: `git_policy:
  Mode: protected
`,
			wantErr: `unknown configuration key "Mode"`,
		},
		{
			name:    "scalar_git_policy",
			content: "git_policy: protected\n",
			wantErr: "expected a YAML mapping",
		},
		{
			name:    "sequence_git_policy",
			content: "git_policy:\n  - main\n",
			wantErr: "expected a YAML mapping",
		},
		{
			name: "unknown_key_via_yaml_merge",
			content: `x_base: &bad_gp
  protected_branchs:
    - main
git_policy:
  <<: *bad_gp
  mode: protected
`,
			wantErr: `unknown configuration key "protected_branchs"`,
		},
	}

	for _, tc := range badGitPolicyCases {
		t.Run("git_policy_"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "gp-"+tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := LoadRaw(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadRaw(%s): got err=%v, want error containing %q", tc.name, err, tc.wantErr)
			}
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Load(%s): got err=%v, want error containing %q", tc.name, err, tc.wantErr)
			}
			if _, _, err := LoadWithWarnings(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadWithWarnings(%s): got err=%v, want error containing %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// (b) Unknown/misspelled keys or non-mapping nodes in operator autonomy must fail closed.
	badAutonomyCases := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name: "misspelled_allow_writes",
			content: `autonomy:
  mode: collaborative
  allow_write: true
`,
			wantErr: `unknown configuration key "allow_write"`,
		},
		{
			name: "wrong_case_mode_key",
			content: `autonomy:
  Mode: autonomous
`,
			wantErr: `unknown configuration key "Mode"`,
		},
		{
			name:    "scalar_autonomy",
			content: "autonomy: autonomous\n",
			wantErr: "expected a YAML mapping",
		},
		{
			name:    "sequence_autonomy",
			content: "autonomy:\n  - collaborative\n",
			wantErr: "expected a YAML mapping",
		},
		{
			name: "unknown_key_via_yaml_merge",
			content: `x_auto: &bad_auto
  allow_write: true
autonomy:
  <<: *bad_auto
  mode: collaborative
`,
			wantErr: `unknown configuration key "allow_write"`,
		},
	}

	for _, tc := range badAutonomyCases {
		t.Run("autonomy_"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "auto-"+tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := LoadRaw(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadRaw(%s): got err=%v, want error containing %q", tc.name, err, tc.wantErr)
			}
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Load(%s): got err=%v, want error containing %q", tc.name, err, tc.wantErr)
			}
			if _, _, err := LoadWithWarnings(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadWithWarnings(%s): got err=%v, want error containing %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// (c) Valid empty/null/omitted/populated/merged git_policy & autonomy configs continue working.
	validCases := []struct {
		name    string
		content string
		check   func(t *testing.T, raw *RawConfig, cfg *Config)
	}{
		{
			name:    "null_sections",
			content: "git_policy:\nautonomy: null\n",
			check: func(t *testing.T, raw *RawConfig, cfg *Config) {
				if raw.GitPolicy.Mode != "" || cfg.GitPolicy.Mode != "" {
					t.Fatalf("expected empty git_policy mode, got raw=%q cfg=%q", raw.GitPolicy.Mode, cfg.GitPolicy.Mode)
				}
				if cfg.Autonomy.Mode != AutonomyModeCollaborative {
					t.Fatalf("expected default autonomy mode %q, got %q", AutonomyModeCollaborative, cfg.Autonomy.Mode)
				}
			},
		},
		{
			name:    "empty_mapping_sections",
			content: "git_policy: {}\nautonomy: {}\n",
			check: func(t *testing.T, raw *RawConfig, cfg *Config) {
				if raw.GitPolicy.Mode != "" || cfg.GitPolicy.Mode != "" {
					t.Fatalf("expected empty git_policy mode, got raw=%q cfg=%q", raw.GitPolicy.Mode, cfg.GitPolicy.Mode)
				}
				if cfg.Autonomy.Mode != AutonomyModeCollaborative {
					t.Fatalf("expected default autonomy mode %q, got %q", AutonomyModeCollaborative, cfg.Autonomy.Mode)
				}
			},
		},
		{
			name: "valid_all_keys_and_merge",
			content: `x_base_gp: &base_gp
  protected_branches:
    - main
    - release/*
  protected_ref_patterns:
    - refs/tags/v*
git_policy:
  <<: *base_gp
  mode: protected
  pass_ttl_minutes: 240
  human_approval_ttl_minutes: 45
  gate_non_protected_force_push: true
  gate_non_protected_deletes: true
autonomy:
  mode: autonomous
  allow_writes: true
  allow_unconfined_test_subprocesses: false
  exec_sandbox_wrapper:
    - bwrap
  require_confirmation_for:
    - destructive_ops
`,
			check: func(t *testing.T, raw *RawConfig, cfg *Config) {
				if cfg.GitPolicy.Mode != GitPolicyModeProtected ||
					!reflect.DeepEqual(cfg.GitPolicy.ProtectedBranches, []string{"main", "release/*"}) ||
					!reflect.DeepEqual(cfg.GitPolicy.ProtectedRefPatterns, []string{"refs/tags/v*"}) ||
					cfg.GitPolicy.PassTTLMinutes != 240 ||
					cfg.GitPolicy.HumanApprovalTTLMinutes != 45 ||
					!cfg.GitPolicy.GateNonProtectedForcePush ||
					!cfg.GitPolicy.GateNonProtectedDeletes {
					t.Fatalf("unexpected resolved GitPolicy: %+v", cfg.GitPolicy)
				}
				if cfg.Autonomy.Mode != AutonomyModeAutonomous ||
					!cfg.Autonomy.AllowWrites ||
					cfg.Autonomy.AllowUnconfinedTestSubprocesses ||
					!reflect.DeepEqual(cfg.Autonomy.ExecSandboxWrapper, []string{"bwrap"}) ||
					!reflect.DeepEqual(cfg.Autonomy.RequireConfirmationFor, []string{"destructive_ops"}) {
					t.Fatalf("unexpected resolved Autonomy: %+v", cfg.Autonomy)
				}
			},
		},
	}

	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "valid-"+tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write valid config: %v", err)
			}
			raw, err := LoadRaw(p)
			if err != nil {
				t.Fatalf("LoadRaw(%s): %v", tc.name, err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatalf("Load(%s): %v", tc.name, err)
			}
			tc.check(t, raw, cfg)
		})
	}

	// (d) Repo-local .crossverify.yaml must continue ignoring git_policy/autonomy cleanly,
	// even if unknown/misspelled keys appear inside those ignored sections.
	ws := filepath.Join(dir, "repo-with-ignored-policy")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	repoYAML := `git_policy:
  mode: advisory
  protected_branchs:
    - none
autonomy:
  mode: autonomous
  allow_write: true
verify_commands:
  test:
    cmd: ["go", "version"]
deny_globs:
  - "private/**"
`
	if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte(repoYAML), 0o600); err != nil {
		t.Fatalf("write .crossverify.yaml: %v", err)
	}
	rc, exists, err := loadRepoConfig(ws)
	if err != nil || !exists || rc == nil {
		t.Fatalf("loadRepoConfig should ignore repo-local git_policy/autonomy cleanly: rc=%+v exists=%v err=%v", rc, exists, err)
	}
	if len(rc.VerifyCommands) != 1 || !reflect.DeepEqual(rc.DenyGlobs, []string{"private/**"}) {
		t.Fatalf("unexpected RepoConfig fields: %+v", rc)
	}
}

func TestWorkingModesAndRestrictedPaths(t *testing.T) {
	// 1. Working mode normalization across all 3 canonical modes and aliases.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", ""},
		{"read-only", AutonomyModeAdvisory},
		{"ReadOnly", AutonomyModeAdvisory},
		{"advisory", AutonomyModeAdvisory},
		{"collaborative", AutonomyModeCollaborative},
		{"collaborative-dev", AutonomyModeCollaborative},
		{"autonomous", AutonomyModeAutonomous},
		{"autonomous-development", AutonomyModeAutonomous},
	} {
		got, err := NormalizeWorkingMode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeWorkingMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := NormalizeWorkingMode("yolo"); err == nil {
		t.Fatalf("expected invalid working mode to error")
	}

	// 2. Display names and policy explanations clearly name all 3 working modes.
	if got := WorkingModeDisplayName(AutonomyConfig{Mode: AutonomyModeAdvisory}); got != "Read-only" {
		t.Fatalf("WorkingModeDisplayName(advisory) = %q, want Read-only", got)
	}
	if got := WorkingModeDisplayName(AutonomyConfig{Mode: AutonomyModeCollaborative, AllowWrites: true}); !strings.Contains(got, "Collaborative Development") || !strings.Contains(got, "writes enabled") {
		t.Fatalf("unexpected collaborative writes display name: %q", got)
	}
	if got := WorkingModeDisplayName(AutonomyConfig{Mode: AutonomyModeAutonomous, AllowWrites: true}); !strings.Contains(got, "Autonomous Development") || !strings.Contains(got, "writes enabled") {
		t.Fatalf("unexpected autonomous writes display name: %q", got)
	}
	expl := ExplainAutonomyPolicy(AutonomyConfig{
		Mode:            AutonomyModeCollaborative,
		AllowWrites:     true,
		RestrictedPaths: []string{"auth/**", "billing/ledger.go"},
	})
	if !strings.Contains(expl, "Collaborative Development") || !strings.Contains(expl, "restricted_paths=[auth/**, billing/ledger.go]") {
		t.Fatalf("ExplainAutonomyPolicy missing working mode or restricted_paths: %q", expl)
	}

	// 3. ValidateAutonomy rejects empty, absolute, traversal, and malformed restricted_paths.
	for _, bad := range []string{"", "   ", "/etc/passwd", "C:/secret.txt", "../outside.go", "auth/[unclosed"} {
		if err := ValidateAutonomy(&AutonomyConfig{Mode: AutonomyModeCollaborative, RestrictedPaths: []string{bad}}); err == nil {
			t.Fatalf("expected ValidateAutonomy to reject restricted_paths=%q", bad)
		}
	}
	if err := ValidateAutonomy(&AutonomyConfig{
		Mode:            AutonomyModeCollaborative,
		RestrictedPaths: []string{"auth/**", "pkg/**/billing_*.go", "deploy/", "services/*/auth/", "**/secrets/", "*.sql"},
	}); err != nil {
		t.Fatalf("expected valid restricted_paths to pass, got %v", err)
	}

	// 4. MatchRestrictedPath handles recursive **, dir prefixes (literal and wildcard), single-segment globs, and exact paths.
	pats := []string{"auth/**", "pkg/**/secret_*.go", "deploy/", "*.sql", "config/prod.yaml"}
	for _, hit := range []string{
		"auth/token.go",
		"auth/oauth/refresh.go",
		"pkg/service/secret_keys.go",
		"pkg/secret_init.go",
		"deploy/k8s.yaml",
		"db/001_init.sql",
		"config/prod.yaml",
	} {
		if !MatchRestrictedPath(hit, pats) {
			t.Fatalf("expected MatchRestrictedPath(%q) = true", hit)
		}
	}
	for _, miss := range []string{
		"pkg/service/handler.go",
		"internal/authz/check.go",
		"deployment_notes.md",
		"config/dev.yaml",
	} {
		if MatchRestrictedPath(miss, pats) {
			t.Fatalf("expected MatchRestrictedPath(%q) = false", miss)
		}
	}

	// Wildcard directory prefixes (trailing "/") must match via segment globs uniformly.
	if !MatchRestrictedPath("services/payments/auth/token.go", []string{"services/*/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(services/payments/auth/token.go, [services/*/auth/]) = true")
	}
	if !MatchRestrictedPath("services/payments/auth/sub/key.go", []string{"services/*/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(services/payments/auth/sub/key.go, [services/*/auth/]) = true")
	}
	if !MatchRestrictedPath("services/payments/auth", []string{"services/*/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(services/payments/auth, [services/*/auth/]) = true")
	}
	if MatchRestrictedPath("services/payments/public/handler.go", []string{"services/*/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(services/payments/public/handler.go, [services/*/auth/]) = false")
	}
	if MatchRestrictedPath("services/payments/authz/token.go", []string{"services/*/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(services/payments/authz/token.go, [services/*/auth/]) = false")
	}
	if !MatchRestrictedPath("a/b/auth/sub/key.go", []string{"**/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(a/b/auth/sub/key.go, [**/auth/]) = true")
	}
	if MatchRestrictedPath("a/b/authz/key.go", []string{"**/auth/"}) {
		t.Fatalf("expected MatchRestrictedPath(a/b/authz/key.go, [**/auth/]) = false")
	}

	// 5. YAML round-trip + Resolve deep-copy preserves restricted_paths without mutating RawConfig.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "restricted.yaml")
	yamlText := `autonomy:
  mode: collaborative
  allow_writes: true
  restricted_paths:
    - "auth/**"
    - "billing/core.go"
models: []
`
	if err := os.WriteFile(cfgPath, []byte(yamlText), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	raw, err := LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw: %v", err)
	}
	resolved, _, err := raw.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !reflect.DeepEqual(resolved.Autonomy.RestrictedPaths, []string{"auth/**", "billing/core.go"}) {
		t.Fatalf("unexpected resolved RestrictedPaths: %v", resolved.Autonomy.RestrictedPaths)
	}
	resolved.Autonomy.RestrictedPaths[0] = "mutated/**"
	if raw.Autonomy.RestrictedPaths[0] != "auth/**" {
		t.Fatalf("Resolve mutated RawConfig.Autonomy.RestrictedPaths: %v", raw.Autonomy.RestrictedPaths)
	}
}
