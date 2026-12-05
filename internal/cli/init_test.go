package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"crossverify/internal/config"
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
			"mode=legacy",
			"protected_branches=main,master",
			"pass_ttl=60m",
			"human_approval_ttl=60m",
			"Migration note:",
			"git_policy.mode: protected",
			"CROSSVERIFY_HOOK_MODE=protected",
			"Autonomy:",
			"mode=collaborative, allow_writes=false",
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
