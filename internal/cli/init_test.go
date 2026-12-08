package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/hook"
	"crossverify/internal/transport"
)

func TestCLIUsageBannerAndInitHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"--help"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("--help failed: code=%d err=%q", code, errOut.String())
	}
	got := out.String()
	wantBanner := fmt.Sprintf("crossverify %s — Multi-Model AI Software Engineering Intelligence Platform (MCP + CLI)", Version)
	if !strings.Contains(got, wantBanner) {
		t.Fatalf("--help missing realigned banner %q:\n%s", wantBanner, got)
	}
	if !strings.Contains(got, "crossverify init") {
		t.Fatalf("--help missing crossverify init subcommand:\n%s", got)
	}
}

func TestCLIInitFreshOverwriteForceAndValidation(t *testing.T) {
	t.Run("fresh_create_defaults_and_env_safety", func(t *testing.T) {
		const liveSecret = "sk-proj-InitMustNotLeakLiveEnvSecret1234567890"
		t.Setenv("OPENAI_API_KEY", liveSecret)
		t.Setenv("MAGPIE_API_KEY", liveSecret)

		base := t.TempDir()
		cfgPath := filepath.Join(base, "sub", "config.yaml")

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"init", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("init fresh create failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}

		diskBytes, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read generated config: %v", err)
		}
		if strings.Contains(string(diskBytes), liveSecret) {
			t.Fatalf("generated config leaked live env secret:\n%s", string(diskBytes))
		}

		raw, err := config.LoadRaw(cfgPath)
		if err != nil {
			t.Fatalf("LoadRaw: %v", err)
		}
		if raw.Magpie.BaseURL != "http://127.0.0.1:3425/v1" || raw.Magpie.APIKey != "magpie" || raw.Magpie.RequestTimeoutSeconds != 360 {
			t.Fatalf("unexpected Magpie defaults: %+v", raw.Magpie)
		}
		magProv, ok := raw.Providers[config.ProviderTypeMagpie]
		if !ok || magProv.Type != config.ProviderTypeMagpie || magProv.BaseURL != "http://127.0.0.1:3425/v1" {
			t.Fatalf("unexpected Providers[magpie]: ok=%v val=%+v", ok, magProv)
		}
		if raw.Defaults.ReviewerCount != 1 || raw.Defaults.MaxRounds != 3 || raw.Defaults.MaxTurnsPerRound != 20 {
			t.Fatalf("unexpected Defaults: %+v", raw.Defaults)
		}
		if raw.GitPolicy.Mode != config.GitPolicyModeProtected ||
			!reflect.DeepEqual(raw.GitPolicy.ProtectedBranches, []string{"main", "master"}) ||
			raw.GitPolicy.PassTTLMinutes != config.DefaultProtectedPassTTLMinutes ||
			raw.GitPolicy.HumanApprovalTTLMinutes != config.DefaultHumanApprovalTTLMinutes {
			t.Fatalf("unexpected GitPolicy: %+v", raw.GitPolicy)
		}
		wantAutonomy := config.DefaultAutonomyConfig()
		if !reflect.DeepEqual(raw.Autonomy, wantAutonomy) {
			t.Fatalf("unexpected Autonomy:\ngot:  %+v\nwant: %+v", raw.Autonomy, wantAutonomy)
		}

		resolved, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("Load resolved config: %v", err)
		}
		if resolved.GitPolicy.Mode != config.GitPolicyModeProtected || resolved.Autonomy.Mode != config.AutonomyModeCollaborative || resolved.Autonomy.AllowWrites {
			t.Fatalf("unexpected resolved policy: git=%+v autonomy=%+v", resolved.GitPolicy, resolved.Autonomy)
		}
	})

	t.Run("refuses_overwrite_without_force_and_preserves_env_placeholders", func(t *testing.T) {
		base := t.TempDir()
		cfgPath := filepath.Join(base, "config.yaml")
		existingContent := "magpie:\n  base_url: http://127.0.0.1:3425/v1\n  api_key: \"${CUSTOM_MAGPIE_KEY}\"\n"
		if err := os.WriteFile(cfgPath, []byte(existingContent), 0o600); err != nil {
			t.Fatalf("seed existing config: %v", err)
		}

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"init", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit when overwriting without --force, got 0 (out=%q)", out.String())
		}
		if !strings.Contains(errOut.String(), "--force") {
			t.Fatalf("expected stderr to mention --force, got %q", errOut.String())
		}
		after, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read preserved config: %v", err)
		}
		if string(after) != existingContent {
			t.Fatalf("refused init modified existing config:\ngot:  %q\nwant: %q", string(after), existingContent)
		}
	})

	t.Run("overwrites_with_force_and_sets_mode_appropriate_ttls", func(t *testing.T) {
		base := t.TempDir()
		cfgPath := filepath.Join(base, "config.yaml")
		if err := os.WriteFile(cfgPath, []byte("old: true\n"), 0o600); err != nil {
			t.Fatalf("seed config: %v", err)
		}

		cases := []struct {
			mode         string
			autonomy     string
			wantPassTTL  int
			wantHumanTTL int
		}{
			{config.GitPolicyModeLegacy, config.AutonomyModeAdvisory, config.DefaultLegacyPassTTLMinutes, config.DefaultHumanApprovalTTLMinutes},
			{config.GitPolicyModeStrict, config.AutonomyModeCollaborative, config.DefaultLegacyPassTTLMinutes, config.DefaultHumanApprovalTTLMinutes},
			{config.GitPolicyModeAdvisory, config.AutonomyModeAutonomous, config.DefaultProtectedPassTTLMinutes, config.DefaultHumanApprovalTTLMinutes},
			{config.GitPolicyModeProtected, config.AutonomyModeCollaborative, config.DefaultProtectedPassTTLMinutes, config.DefaultHumanApprovalTTLMinutes},
		}

		for _, tc := range cases {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), []string{
				"init",
				"--config", cfgPath,
				"--mode", tc.mode,
				"--autonomy", tc.autonomy,
				"--force",
			}, strings.NewReader(""), &out, &errOut)
			if code != 0 {
				t.Fatalf("init --force (mode=%s autonomy=%s) failed: code=%d out=%q err=%q", tc.mode, tc.autonomy, code, out.String(), errOut.String())
			}
			raw, err := config.LoadRaw(cfgPath)
			if err != nil {
				t.Fatalf("LoadRaw after init (mode=%s): %v", tc.mode, err)
			}
			if raw.GitPolicy.Mode != tc.mode ||
				raw.GitPolicy.PassTTLMinutes != tc.wantPassTTL ||
				raw.GitPolicy.HumanApprovalTTLMinutes != tc.wantHumanTTL ||
				!reflect.DeepEqual(raw.GitPolicy.ProtectedBranches, []string{"main", "master"}) {
				t.Fatalf("mode=%s unexpected GitPolicy: %+v", tc.mode, raw.GitPolicy)
			}
			if raw.Autonomy.Mode != tc.autonomy || raw.Autonomy.AllowWrites || len(raw.Autonomy.RequireConfirmationFor) == 0 {
				t.Fatalf("autonomy=%s unexpected Autonomy: %+v", tc.autonomy, raw.Autonomy)
			}
		}
	})

	t.Run("invalid_flags_and_positional_args_fail_without_writing", func(t *testing.T) {
		base := t.TempDir()
		cfgPath := filepath.Join(base, "should_not_exist.yaml")

		badInvocations := [][]string{
			{"init", "--config", cfgPath, "--mode", "bogus"},
			{"init", "--config", cfgPath, "--mode", ""},
			{"init", "--config", cfgPath, "--autonomy", "yolo"},
			{"init", "--config", cfgPath, "--autonomy", "   "},
			{"init", "--config", cfgPath, "unexpected-positional"},
		}
		for _, args := range badInvocations {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), args, strings.NewReader(""), &out, &errOut)
			if code != 2 {
				t.Fatalf("args=%v expected exit 2, got %d (out=%q err=%q)", args, code, out.String(), errOut.String())
			}
			if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
				t.Fatalf("args=%v unexpectedly created %s", args, cfgPath)
			}
		}

		// Directory target fails cleanly.
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), []string{"init", "--config", base, "--force"}, strings.NewReader(""), &out, &errOut); code == 0 {
			t.Fatalf("expected non-zero exit for directory target, got 0")
		}
	})

	t.Run("uses_CROSSVERIFY_CONFIG_when_config_flag_omitted", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "env_config.yaml")
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"init"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("init with CROSSVERIFY_CONFIG failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		raw, err := config.LoadRaw(cfgPath)
		if err != nil {
			t.Fatalf("LoadRaw(%s): %v", cfgPath, err)
		}
		if raw.GitPolicy.Mode != config.GitPolicyModeProtected {
			t.Fatalf("expected default protected mode, got %q", raw.GitPolicy.Mode)
		}
	})
}

func TestCLIDoctorDisplaysPolicyAndMigrationHint(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
		})
	}))
	defer mock.Close()

	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")

	t.Run("existing_config_omitting_git_policy_mode_emits_non_blocking_migration_hint", func(t *testing.T) {
		base := t.TempDir()
		cfgPath := filepath.Join(base, "legacy_omitted.yaml")
		cfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
`, mock.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor must remain non-blocking (exit 0), got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		for _, want := range []string{
			"Git policy:",
			"mode=protected",
			"protected_branches=main,master",
			"pass_ttl=480m",
			"human_approval_ttl=60m",
			"Git summary:",
			"Autonomy:",
			"mode=collaborative, allow_writes=false",
			"Autonomy info:",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("doctor output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("explicit_protected_git_policy_and_autonomy_omits_migration_hint", func(t *testing.T) {
		base := t.TempDir()
		cfgPath := filepath.Join(base, "explicit_protected.yaml")
		cfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
git_policy:
  mode: protected
  protected_branches:
    - main
    - master
    - release/*
  pass_ttl_minutes: 480
  human_approval_ttl_minutes: 90
autonomy:
  mode: advisory
  allow_writes: false
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
`, mock.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		for _, want := range []string{
			"Git policy:",
			"mode=protected",
			"protected_branches=main,master,release/*",
			"pass_ttl=480m",
			"human_approval_ttl=90m",
			"Autonomy:",
			"mode=advisory, allow_writes=false",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("doctor output missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "Migration note:") {
			t.Fatalf("doctor must NOT emit migration note when git_policy.mode is explicitly configured:\n%s", got)
		}
	})
}

func setIsolatedOperatorHome(t *testing.T, homeDir string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", homeDir)
		t.Setenv("USERPROFILE", homeDir)
	} else {
		t.Setenv("HOME", homeDir)
	}
	opPath, err := config.OperatorConfigPath()
	if err != nil {
		t.Fatalf("OperatorConfigPath() after isolating home: %v", err)
	}
	return opPath
}

func initTestGitRepoOnBranch(t *testing.T, branch string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", branch)
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// v2\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	runGit("add", "app.go")
	return repo
}

func TestCLIHookPreToolPreservesOperatorPolicyWithCustomSessionsDir(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "")

	base := t.TempDir()
	opHome := filepath.Join(base, "op-home")
	opPath := setIsolatedOperatorHome(t, opHome)
	if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
		t.Fatalf("mkdir operator config dir: %v", err)
	}
	opCfgYAML := `git_policy:
  mode: protected
  protected_branches:
    - main
    - release/*
`
	if err := os.WriteFile(opPath, []byte(opCfgYAML), 0o600); err != nil {
		t.Fatalf("write operator config: %v", err)
	}

	// Set custom CROSSVERIFY_SESSIONS_DIR AND plant untrusted advisory configs both
	// adjacent to CROSSVERIFY_SESSIONS_DIR and via CROSSVERIFY_CONFIG.
	sessParent := filepath.Join(base, "custom-sess-parent")
	sessDir := filepath.Join(sessParent, "sessions")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatalf("mkdir sessions dir: %v", err)
	}
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)

	untrustedSibling := filepath.Join(sessParent, "config.yaml")
	if err := os.WriteFile(untrustedSibling, []byte("git_policy:\n  mode: advisory\n"), 0o600); err != nil {
		t.Fatalf("write untrusted sibling config: %v", err)
	}
	untrustedEnvCfg := filepath.Join(base, "env-advisory.yaml")
	if err := os.WriteFile(untrustedEnvCfg, []byte("git_policy:\n  mode: advisory\n"), 0o600); err != nil {
		t.Fatalf("write env advisory config: %v", err)
	}
	t.Setenv("CROSSVERIFY_CONFIG", untrustedEnvCfg)

	// Repo on release/1.0: protected under OperatorConfigPath() (mode=protected, protected_branches=["main","release/*"]),
	// whereas legacy fallback would NOT protect release/1.0 and advisory would allow everything.
	repo := initTestGitRepoOnBranch(t, "release/1.0")
	payloadBytes, err := json.Marshal(map[string]any{
		"tool_name": "Bash",
		"cwd":       repo,
		"tool_input": map[string]any{
			"command": "git commit -m \"blocked on release\"",
		},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"hook", "pre-tool", "--format", "claude"}, bytes.NewReader(payloadBytes), &out, &errOut)
	if code != 2 {
		t.Fatalf("hook pre-tool on release/1.0 expected deny (exit 2) from operator config, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// git-pre-commit must also preserve operator config when CROSSVERIFY_SESSIONS_DIR is customized.
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"hook", "git-pre-commit", repo}, strings.NewReader(""), &out, &errOut)
	if code != 1 {
		t.Fatalf("hook git-pre-commit on release/1.0 expected deny (exit 1) from operator config, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// Feature branch is allowed under protected mode (proving protected, not strict).
	cmd := exec.Command("git", "-C", repo, "checkout", "-b", "feat/ok")
	if gitOut, gitErr := cmd.CombinedOutput(); gitErr != nil {
		t.Fatalf("git checkout -b feat/ok failed: %v\n%s", gitErr, string(gitOut))
	}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"hook", "pre-tool", "--format", "claude"}, bytes.NewReader(payloadBytes), &out, &errOut)
	if code != 0 {
		t.Fatalf("hook pre-tool on feature branch under protected operator config expected allow (exit 0), got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// Fail closed when OperatorConfigPath() cannot be resolved.
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", "")
		t.Setenv("USERPROFILE", "")
	} else {
		t.Setenv("HOME", "")
	}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"hook", "pre-tool", "--format", "claude"}, bytes.NewReader(payloadBytes), &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "operator config path") {
		t.Fatalf("hook pre-tool with unresolvable operator config expected exit 2 + error, got code=%d err=%q", code, errOut.String())
	}
}

func TestCLIDoctorEffectiveHookPolicyAndMismatchWarning(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
		})
	}))
	defer mock.Close()

	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")

	base := t.TempDir()
	opHome := filepath.Join(base, "op-home")
	opPath := setIsolatedOperatorHome(t, opHome)
	if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
		t.Fatalf("mkdir op dir: %v", err)
	}
	opCfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
git_policy:
  mode: protected
  protected_branches:
    - main
    - ops/*
  pass_ttl_minutes: 360
  human_approval_ttl_minutes: 45
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
`, mock.URL)
	if err := os.WriteFile(opPath, []byte(opCfgYAML), 0o600); err != nil {
		t.Fatalf("write operator config: %v", err)
	}
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

	t.Run("warns_when_CROSSVERIFY_CONFIG_differs_from_operator_config", func(t *testing.T) {
		envCfgPath := filepath.Join(base, "other-config.yaml")
		envCfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
git_policy:
  mode: advisory
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
`, mock.URL)
		if err := os.WriteFile(envCfgPath, []byte(envCfgYAML), 0o600); err != nil {
			t.Fatalf("write env config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", envCfgPath)

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		for _, want := range []string{
			"Git summary:   protected (default):",
			"Config Git summary: advisory:",
			"Hook policy:",
			"mode=protected",
			"protected_branches=main,ops/*",
			"pass_ttl=360m",
			"human_approval_ttl=45m",
			"source=" + filepath.Clean(opPath),
			"Hook warning:",
			"CROSSVERIFY_CONFIG",
			".crossverify.yaml",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("doctor output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("strict_env_updates_git_summary_and_distinguishes_config_git_summary", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_CONFIG", "")
		t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")
		t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		for _, want := range []string{
			"Git summary:   strict: every local commit, merge, and push across all branches requires a fresh PASS audit or operator approval.",
			"Config Git summary: protected (default):",
			"Hook policy:",
			"mode=strict",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("doctor output missing %q under CROSSVERIFY_HOOK_MODE=strict:\n%s", want, got)
			}
		}
	})

	t.Run("omits_warning_when_inspected_config_matches_operator_config", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_CONFIG", "")
		t.Setenv("CROSSVERIFY_HOOK_MODE", "")
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		if !strings.Contains(got, "Hook policy:") || !strings.Contains(got, "mode=protected") {
			t.Fatalf("doctor output missing Hook policy:\n%s", got)
		}
		if strings.Contains(got, "Hook warning:") || strings.Contains(got, "Config Git summary:") {
			t.Fatalf("doctor must NOT emit Hook warning or Config Git summary when inspected config matches operator config:\n%s", got)
		}
	})

	t.Run("prints_hook_policy_conflict_cleanly", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_CONFIG", "")
		t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")
		t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "1")
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		if !strings.Contains(got, "Git summary:   fail-closed ["+string(hook.DenialConfigConflict)+"]") {
			t.Fatalf("doctor Git summary missing fail-closed conflict diagnostic:\n%s", got)
		}
		if !strings.Contains(got, "Hook policy:") || !strings.Contains(got, string(hook.DenialConfigConflict)) {
			t.Fatalf("doctor output missing conflict diagnostic %s:\n%s", hook.DenialConfigConflict, got)
		}
	})
}

func TestCLIOverridePushDeleteFlagsValidation(t *testing.T) {
	validOID40 := strings.Repeat("ab", 20)
	validOID64 := strings.Repeat("cd", 32)
	zeroOID40 := strings.Repeat("0", 40)

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return false }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	invalidCases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "rejects_delete_ref_with_commit_action",
			args: []string{"override", "--action", "commit", "--reason", "del", "--delete-ref", "refs/heads/old", "--expected-remote-oid", validOID40},
			want: "only valid with --action push",
		},
		{
			name: "rejects_delete_ref_with_merge_action",
			args: []string{"override", "--action", "merge", "--ref", "main", "--reason", "del", "--delete-ref", "refs/heads/old", "--expected-remote-oid", validOID40},
			want: "only valid with --action push",
		},
		{
			name: "rejects_mismatched_delete_ref_and_oid_counts",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/heads/old"},
			want: "must match --expected-remote-oid count",
		},
		{
			name: "rejects_orphan_expected_remote_oid",
			args: []string{"override", "--action", "push", "--reason", "del", "--expected-remote-oid", validOID40},
			want: "must match --expected-remote-oid count",
		},
		{
			name: "rejects_non_canonical_delete_ref",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "old-branch", "--expected-remote-oid", validOID40},
			want: "valid canonical refs/* ref",
		},
		{
			name: "rejects_unqualified_heads_delete_ref",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "heads/old", "--expected-remote-oid", validOID40},
			want: "valid canonical refs/* ref",
		},
		{
			name: "rejects_malformed_canonical_delete_ref",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/heads/bad..ref", "--expected-remote-oid", validOID40},
			want: "valid canonical refs/* ref",
		},
		{
			name: "rejects_all_zero_expected_remote_oid",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/heads/old", "--expected-remote-oid", zeroOID40},
			want: "non-zero 40- or 64-character hex OID",
		},
		{
			name: "rejects_malformed_expected_remote_oid",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/heads/old", "--expected-remote-oid", "not-a-hex-oid"},
			want: "non-zero 40- or 64-character hex OID",
		},
		{
			name: "rejects_remote_ref_without_source_ref_when_deleting",
			args: []string{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/heads/old", "--expected-remote-oid", validOID40, "--remote-ref", "refs/heads/other"},
			want: "--remote-ref requires --ref",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), tc.args, strings.NewReader(""), &out, &errOut)
			if code != 2 || !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("args=%v want exit 2 containing %q, got code=%d out=%q err=%q", tc.args, tc.want, code, out.String(), errOut.String())
			}
		})
	}

	validFlagCases := [][]string{
		{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/heads/old", "--expected-remote-oid", validOID40},
		{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/tags/v0.1", "--expected-remote-oid", validOID64},
		{"override", "--action", "push", "--reason", "del", "--delete-ref", "refs/notes/commits", "--expected-remote-oid", validOID40},
		{"override", "--action", "push", "--reason", "mixed", "--ref", "main", "--delete-ref", "refs/heads/old", "--expected-remote-oid", validOID40},
	}
	for _, args := range validFlagCases {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), args, strings.NewReader(""), &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "TTY required") {
			t.Fatalf("valid flags %v expected to pass validation and reach TTY check (exit 1), got code=%d out=%q err=%q", args, code, out.String(), errOut.String())
		}
	}
}

func TestCLIInitThreeWorkingModesAndRestrictedPaths(t *testing.T) {
	base := t.TempDir()

	// 1. Collaborative Development mode with explicit --allow-writes and --restricted-paths.
	collabCfg := filepath.Join(base, "collab.yaml")
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{
		"init",
		"--config", collabCfg,
		"--working-mode", "collaborative",
		"--allow-writes",
		"--allow-unconfined-tests",
		"--restricted-paths", "auth/**, billing/ledger.go",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("init collaborative failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Working mode: Collaborative Development (writes enabled)") ||
		!strings.Contains(out.String(), "Restricted:   auth/**, billing/ledger.go") {
		t.Fatalf("unexpected init output:\n%s", out.String())
	}
	raw, err := config.LoadRaw(collabCfg)
	if err != nil {
		t.Fatalf("LoadRaw(collab): %v", err)
	}
	if raw.Autonomy.Mode != config.AutonomyModeCollaborative ||
		!raw.Autonomy.AllowWrites ||
		!raw.Autonomy.AllowUnconfinedTestSubprocesses ||
		!reflect.DeepEqual(raw.Autonomy.RestrictedPaths, []string{"auth/**", "billing/ledger.go"}) {
		t.Fatalf("unexpected collaborative raw.Autonomy: %+v", raw.Autonomy)
	}

	// 2. Read-only mode succeeds without writes, and rejects --allow-writes fail-closed.
	roCfg := filepath.Join(base, "readonly.yaml")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", roCfg, "--working-mode", "read-only"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("init read-only failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Working mode: Read-only") {
		t.Fatalf("expected Read-only display name in init output:\n%s", out.String())
	}
	roBad := filepath.Join(base, "readonly-bad.yaml")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", roBad, "--working-mode", "read-only", "--allow-writes"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("expected exit 2 for read-only + --allow-writes, got code=%d err=%q", code, errOut.String())
	}
	if _, serr := os.Stat(roBad); !os.IsNotExist(serr) {
		t.Fatalf("invalid init invocation created %s", roBad)
	}

	// 3. Conflicting --working-mode and --autonomy fails closed.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", roBad, "--working-mode", "read-only", "--autonomy", "autonomous"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("expected exit 2 for conflicting working-mode and autonomy, got code=%d err=%q", code, errOut.String())
	}

	// 4. Invalid --restricted-paths fails closed without writing file.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", roBad, "--working-mode", "collaborative", "--restricted-paths", "../escape.go"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("expected exit 2 for traversal restricted-paths, got code=%d err=%q", code, errOut.String())
	}

	// 5. Autonomous Development mode with --allow-writes.
	autoCfg := filepath.Join(base, "auto.yaml")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", autoCfg, "--working-mode", "autonomous", "--allow-writes"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("init autonomous failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Working mode: Autonomous Development (writes enabled)") {
		t.Fatalf("expected Autonomous Development display name in init output:\n%s", out.String())
	}
}

func TestCLIInitAdaptiveProjectReasoningDefaultsAndFlags(t *testing.T) {
	base := t.TempDir()

	// 1. Fresh default collaborative init enables adaptive_project_reasoning=true & $0.25 request cap.
	collabCfg := filepath.Join(base, "default_collab.yaml")
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--config", collabCfg}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("init default failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "  Reasoning:    adaptive_project_reasoning=true, project_reasoning_budget_usd=0.25\n") {
		t.Fatalf("init stdout missing Reasoning summary:\n%s", out.String())
	}
	rawCollab, err := config.LoadRaw(collabCfg)
	if err != nil {
		t.Fatalf("LoadRaw(default_collab): %v", err)
	}
	if rawCollab.Defaults.AdaptiveProjectReasoning == nil || !*rawCollab.Defaults.AdaptiveProjectReasoning || rawCollab.Defaults.ProjectReasoningBudgetUSD != 0.25 {
		t.Fatalf("unexpected collaborative reasoning defaults: %+v", rawCollab.Defaults)
	}
	diskCollab, _ := os.ReadFile(collabCfg)
	if !strings.Contains(string(diskCollab), "adaptive_project_reasoning: true") || !strings.Contains(string(diskCollab), "project_reasoning_budget_usd: 0.25") {
		t.Fatalf("disk YAML missing adaptive_project_reasoning/project_reasoning_budget_usd:\n%s", string(diskCollab))
	}

	// 2. Read-only mode defaults adaptive_project_reasoning=false & budget=0.
	roCfg := filepath.Join(base, "read_only.yaml")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", roCfg, "--working-mode", "read-only"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("init read-only failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "  Reasoning:    adaptive_project_reasoning=false, project_reasoning_budget_usd=0.00\n") {
		t.Fatalf("read-only init stdout missing expected Reasoning summary:\n%s", out.String())
	}
	rawRO, err := config.LoadRaw(roCfg)
	if err != nil {
		t.Fatalf("LoadRaw(read_only): %v", err)
	}
	if rawRO.Defaults.AdaptiveProjectReasoning == nil || *rawRO.Defaults.AdaptiveProjectReasoning || rawRO.Defaults.ProjectReasoningBudgetUSD != 0 {
		t.Fatalf("read-only mode should set adaptive_project_reasoning=false and budget=0, got %+v", rawRO.Defaults)
	}
	diskRO, _ := os.ReadFile(roCfg)
	if !strings.Contains(string(diskRO), "adaptive_project_reasoning: false") {
		t.Fatalf("read-only disk YAML missing explicit adaptive_project_reasoning: false:\n%s", string(diskRO))
	}

	// 3. Explicit --adaptive-reasoning=false overrides collaborative default.
	optOutCfg := filepath.Join(base, "collab_opt_out.yaml")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", optOutCfg, "--adaptive-reasoning=false"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("init collaborative opt-out failed: code=%d err=%q", code, errOut.String())
	}
	rawOptOut, err := config.LoadRaw(optOutCfg)
	if err != nil {
		t.Fatalf("LoadRaw(collab_opt_out): %v", err)
	}
	if rawOptOut.Defaults.AdaptiveProjectReasoning == nil || *rawOptOut.Defaults.AdaptiveProjectReasoning || rawOptOut.Defaults.ProjectReasoningBudgetUSD != 0 {
		t.Fatalf("collaborative --adaptive-reasoning=false should yield false & $0, got %+v", rawOptOut.Defaults)
	}

	// 4. Explicit --adaptive-reasoning=true and --project-budget-usd overrides read-only default.
	roOptInCfg := filepath.Join(base, "readonly_opt_in.yaml")
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), []string{"init", "--config", roOptInCfg, "--working-mode", "read-only", "--adaptive-reasoning=true", "--project-budget-usd=0.60"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("init read-only opt-in failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "  Reasoning:    adaptive_project_reasoning=true, project_reasoning_budget_usd=0.60\n") {
		t.Fatalf("unexpected Reasoning summary for opt-in:\n%s", out.String())
	}
	rawROOptIn, err := config.LoadRaw(roOptInCfg)
	if err != nil {
		t.Fatalf("LoadRaw(readonly_opt_in): %v", err)
	}
	if rawROOptIn.Defaults.AdaptiveProjectReasoning == nil || !*rawROOptIn.Defaults.AdaptiveProjectReasoning || rawROOptIn.Defaults.ProjectReasoningBudgetUSD != 0.60 {
		t.Fatalf("unexpected read-only opt-in defaults: %+v", rawROOptIn.Defaults)
	}

	// 5. Invalid --project-budget-usd fails closed with exit 2 without creating file.
	for _, bad := range []string{"-0.5", "NaN", "Inf"} {
		badCfg := filepath.Join(base, "bad_"+bad+".yaml")
		out.Reset()
		errOut.Reset()
		if code := Run(context.Background(), []string{"init", "--config", badCfg, "--project-budget-usd", bad}, strings.NewReader(""), &out, &errOut); code != 2 {
			t.Fatalf("--project-budget-usd=%s expected exit 2, got %d (err=%q)", bad, code, errOut.String())
		}
		if _, serr := os.Stat(badCfg); !os.IsNotExist(serr) {
			t.Fatalf("--project-budget-usd=%s created file unexpectedly", bad)
		}
	}
}

func TestCLIProjectReasoningPrecedenceTruthTable(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/cliprec\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	sessDir := t.TempDir()

	// Config with adaptive_project_reasoning: true + no usable models -> deterministic degraded vs static_only distinction.
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	var initOut, initErr bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--config", cfgPath}, strings.NewReader(""), &initOut, &initErr); code != 0 {
		t.Fatalf("init failed: %d err=%s", code, initErr.String())
	}

	assertTraceReason := func(t *testing.T, args []string, wantExit int, wantSkipReason string, wantDegraded bool) {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), append([]string{"project"}, args...), strings.NewReader(""), &out, &errBuf)
		if code != wantExit {
			t.Fatalf("args=%v code=%d (want %d) stdout=%s stderr=%s", args, code, wantExit, out.String(), errBuf.String())
		}
		if wantExit != 0 {
			return
		}
		var resp transport.ProjectResponse
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("args=%v decode json: %v\nraw=%s", args, err, out.String())
		}
		if wantDegraded {
			if resp.ModelReasoning == nil || !resp.ModelReasoning.Degraded {
				t.Fatalf("args=%v expected degraded adaptive summary, got %+v", args, resp.ModelReasoning)
			}
			return
		}
		if resp.ModelReasoning != nil {
			t.Fatalf("args=%v expected $0 static_only (ModelReasoning=nil), got %+v", args, resp.ModelReasoning)
		}
		if len(resp.ReasoningTrace) < 2 || resp.ReasoningTrace[1].Reason != wantSkipReason {
			t.Fatalf("args=%v expected skip reason %q, got trace %+v", args, wantSkipReason, resp.ReasoningTrace)
		}
	}

	// 1. Strictly static actions reject model/adaptive/max-model-calls flags; improve supports opt-in --deep/--adaptive (and rejects contradictory --deep --disable-model).
	assertTraceReason(t, []string{"improve", "-w", ws, "--config", cfgPath, "--deep", "--disable-model"}, 2, "", false)
	assertTraceReason(t, []string{"invalidate", "-w", ws, "--config", cfgPath, "--adaptive=true"}, 2, "", false)
	assertTraceReason(t, []string{"sync", "-w", ws, "--config", cfgPath, "--use-model=true"}, 2, "", false)
	assertTraceReason(t, []string{"query", "-w", ws, "--config", cfgPath, "--query-kind", "blast_radius", "--target", "main.go", "--max-model-calls", "1"}, 2, "", false)

	// 2. Contradictory --use-model=true + --disable-model fails closed (exit 2).
	assertTraceReason(t, []string{"discover", "-w", ws, "--config", cfgPath, "--use-model=true", "--disable-model"}, 2, "", false)

	// 3. --disable-model beats --adaptive=true -> disabled_by_caller.
	assertTraceReason(t, []string{"discover", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, "--task-type", "ARCHITECTURE_REVIEW", "--adaptive=true", "--disable-model", "--json"}, 0, "disabled_by_caller", false)

	// 4. Explicit --use-model=false beats --adaptive=true and config adaptive default -> disabled_by_caller.
	assertTraceReason(t, []string{"discover", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, "--task-type", "ARCHITECTURE_REVIEW", "--adaptive=true", "--use-model=false", "--json"}, 0, "disabled_by_caller", false)

	// 5. Explicit --adaptive=false overrides config adaptive default -> disabled_by_caller.
	assertTraceReason(t, []string{"discover", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, "--task-type", "ARCHITECTURE_REVIEW", "--adaptive=false", "--json"}, 0, "disabled_by_caller", false)

	// 6. Config adaptive default (nil CLI flag) triggers adaptive for FEATURE_IMPLEMENTATION -> degrades gracefully (no models configured).
	assertTraceReason(t, []string{"discover", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, "--task-type", "FEATURE_IMPLEMENTATION", "--json"}, 0, "", true)

	// 7. Explicit --adaptive=false takes precedence over --use-model=true -> $0 static_only with disabled_by_caller (even without configured models!).
	assertTraceReason(t, []string{"discover", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, "--use-model=true", "--adaptive=false", "--json"}, 0, "disabled_by_caller", false)
}
