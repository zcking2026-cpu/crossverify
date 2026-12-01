package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestLoadConfigDefaultsAndEnvExpansion(t *testing.T) {
	t.Setenv("TEST_MAGPIE_KEY", "secret-123")
	t.Setenv("TEST_MAGPIE_URL", "http://127.0.0.1:4444/v1")

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "does-not-exist.yaml")
	if _, err := Load(missingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing config, got: %v", err)
	}

	p := filepath.Join(dir, "config.yaml")
	raw := `magpie:
  base_url: "${TEST_MAGPIE_URL}"
  api_key: "${TEST_MAGPIE_KEY}"
prompts_dir: "custom-prompts"
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Magpie.BaseURL != "http://127.0.0.1:4444/v1" {
		t.Fatalf("BaseURL = %q, want expanded env URL", cfg.Magpie.BaseURL)
	}
	if cfg.Magpie.APIKey != "secret-123" {
		t.Fatalf("APIKey = %q, want secret-123", cfg.Magpie.APIKey)
	}
	if cfg.Magpie.RequestTimeoutSeconds != 180 {
		t.Fatalf("RequestTimeoutSeconds = %d, want 180", cfg.Magpie.RequestTimeoutSeconds)
	}
	if cfg.PromptsDir != "custom-prompts" {
		t.Fatalf("PromptsDir = %q, want custom-prompts", cfg.PromptsDir)
	}
	if cfg.Defaults.WaitSeconds != 25 {
		t.Fatalf("WaitSeconds = %d, want 25", cfg.Defaults.WaitSeconds)
	}
	if cfg.Defaults.MaxRounds != 3 {
		t.Fatalf("MaxRounds = %d, want 3", cfg.Defaults.MaxRounds)
	}
	if cfg.Defaults.MaxTurnsPerRound != 20 {
		t.Fatalf("MaxTurnsPerRound = %d, want 20", cfg.Defaults.MaxTurnsPerRound)
	}
	if cfg.Defaults.ReviewerCount != 1 {
		t.Fatalf("ReviewerCount = %d, want 1", cfg.Defaults.ReviewerCount)
	}
	if cfg.Defaults.ReverifyScope != types.ScopeFailingOnly {
		t.Fatalf("ReverifyScope = %q, want %q", cfg.Defaults.ReverifyScope, types.ScopeFailingOnly)
	}
	if cfg.Defaults.AllowSameFamily {
		t.Fatalf("AllowSameFamily = true, want false")
	}
	if len(cfg.Models) != 1 || cfg.Models[0].APIFormat != "openai_chat" {
		t.Fatalf("expected default APIFormat openai_chat, got %+v", cfg.Models)
	}

	// Verify default Magpie URL and API key when omitted.
	p2 := filepath.Join(dir, "minimal.yaml")
	if err := os.WriteFile(p2, []byte("models: []\n"), 0o600); err != nil {
		t.Fatalf("write minimal config: %v", err)
	}
	cfg2, err := Load(p2)
	if err != nil {
		t.Fatalf("Load minimal failed: %v", err)
	}
	if cfg2.Magpie.BaseURL != "http://127.0.0.1:3425/v1" || cfg2.Magpie.APIKey != "magpie" {
		t.Fatalf("unexpected default magpie config: %+v", cfg2.Magpie)
	}
}

func TestDetectHostFamilyPrecedence(t *testing.T) {
	if got := DetectHostFamily("openai", "anthropic", "antigravity-desktop"); got != "openai" {
		t.Fatalf("explicit precedence failed: got %q", got)
	}
	if got := DetectHostFamily("", "anthropic", "antigravity-desktop"); got != "anthropic" {
		t.Fatalf("env precedence failed: got %q", got)
	}
	cases := map[string]string{
		"antigravity-desktop": "google",
		"AGY":                 "google",
		"Codex Desktop":       "openai",
		"claude-ai":           "anthropic",
		"Claude Desktop":      "anthropic",
		"unknown-client":      "",
	}
	for client, want := range cases {
		if got := DetectHostFamily("", "", client); got != want {
			t.Fatalf("client %q => %q, want %q", client, got, want)
		}
	}
}

func TestSelectReviewersCrossFamilyAndExplicitPinning(t *testing.T) {
	cfg := &Config{
		Defaults: DefaultsConfig{
			ReviewerCount:   1,
			AllowSameFamily: false,
		},
		Models: []types.ModelConfig{
			{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "antigravity/gemini-2.5-pro"},
			{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6"},
			{Alias: "claude-sonnet", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-sonnet-4-6"},
			{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"},
		},
	}

	// 1. Auto-select count=1 excludes google -> picks claude-opus.
	got, err := SelectReviewers(cfg, SelectionRequest{HostFamily: "google"})
	if err != nil {
		t.Fatalf("auto count=1 error: %v", err)
	}
	if len(got) != 1 || got[0].Alias != "claude-opus" {
		t.Fatalf("auto count=1 got %+v, want [claude-opus]", got)
	}

	// 2. Auto-select count=2 prefers distinct non-host families first -> [claude-opus, codex-gpt] (not claude-sonnet!).
	got, err = SelectReviewers(cfg, SelectionRequest{HostFamily: "google", ReviewerCount: 2})
	if err != nil {
		t.Fatalf("auto count=2 error: %v", err)
	}
	if len(got) != 2 || got[0].Alias != "claude-opus" || got[1].Alias != "codex-gpt" {
		t.Fatalf("auto count=2 got %+v, want [claude-opus, codex-gpt]", got)
	}

	// 3. Auto-select count=3 takes remaining non-host model after distinct families exhausted.
	got, err = SelectReviewers(cfg, SelectionRequest{HostFamily: "google", ReviewerCount: 3})
	if err != nil {
		t.Fatalf("auto count=3 error: %v", err)
	}
	if len(got) != 3 || got[2].Alias != "claude-sonnet" {
		t.Fatalf("auto count=3 got %+v, want 3rd claude-sonnet", got)
	}

	// 4. Fail-closed when host family unknown and no explicit models/target_families.
	if _, err := SelectReviewers(cfg, SelectionRequest{}); err == nil {
		t.Fatalf("expected fail-closed error when HostFamily empty and no explicit targets")
	}

	// 5. Explicit same-family rejected unless allow_same_family=true.
	if _, err := SelectReviewers(cfg, SelectionRequest{HostFamily: "google", Models: []string{"agy-gemini"}}); err == nil {
		t.Fatalf("expected error for explicit same-family model without AllowSameFamily")
	}
	got, err = SelectReviewers(cfg, SelectionRequest{HostFamily: "google", Models: []string{"agy-gemini"}, AllowSameFamily: true})
	if err != nil || len(got) != 1 || got[0].Alias != "agy-gemini" {
		t.Fatalf("expected AllowSameFamily=true to allow agy-gemini, got %+v, err=%v", got, err)
	}

	// 6. Unmapped explicit model rejected with config.yaml / doctor guidance.
	_, err = SelectReviewers(cfg, SelectionRequest{HostFamily: "google", Models: []string{"unknown/foo"}})
	if err == nil || (!strings.Contains(err.Error(), "config.yaml") && !strings.Contains(err.Error(), "doctor")) {
		t.Fatalf("expected unmapped model error mentioning config.yaml/doctor, got: %v", err)
	}

	// 7. Explicit models overrides ReviewerCount=2 and accepts full provider/model ID too.
	got, err = SelectReviewers(cfg, SelectionRequest{HostFamily: "google", Models: []string{"codex/gpt-5.4"}, ReviewerCount: 2})
	if err != nil || len(got) != 1 || got[0].Alias != "codex-gpt" {
		t.Fatalf("explicit full model ID failed: got %+v, err=%v", got, err)
	}
}

func TestTrustedCommandsAndWindowsUnicodePathNormalization(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ai程序插件", "测试项目")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	repoCfgPath := filepath.Join(ws, ".crossverify.yaml")
	repoYAML := `verify_commands:
  test:
    cmd: ["go", "test", "./..."]
    timeout_seconds: 90
`
	if err := os.WriteFile(repoCfgPath, []byte(repoYAML), 0o600); err != nil {
		t.Fatalf("write .crossverify.yaml: %v", err)
	}

	cfgPath := filepath.Join(base, "global-config.yaml")
	if err := os.WriteFile(cfgPath, []byte("models: []\n"), 0o600); err != nil {
		t.Fatalf("write global config: %v", err)
	}

	// 1. Before trusting: empty map + untrusted warning.
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cmds, warns := ResolveTrustedCommands(cfg, ws)
	if len(cmds) != 0 || len(warns) == 0 {
		t.Fatalf("before trust: want 0 cmds and warning, got cmds=%v warns=%v", cmds, warns)
	}

	// 2. Trust using mixed slash & drive case variant.
	variantA := strings.ReplaceAll(ws, `\`, `/`) + "/"
	if len(variantA) > 1 && variantA[1] == ':' {
		variantA = strings.ToUpper(variantA[:1]) + variantA[1:]
	}
	sha, names, err := TrustWorkspaceCommands(cfgPath, variantA)
	if err != nil || sha == "" || len(names) != 1 || names[0] != "test" {
		t.Fatalf("TrustWorkspaceCommands failed: sha=%q names=%v err=%v", sha, names, err)
	}

	// 3. Lookup using opposite drive-case & backslash variant succeeds with zero warnings.
	cfg, err = Load(cfgPath)
	if err != nil {
		t.Fatalf("reload cfg: %v", err)
	}
	variantB := filepath.FromSlash(ws)
	if len(variantB) > 1 && variantB[1] == ':' {
		variantB = strings.ToLower(variantB[:1]) + variantB[1:]
	}
	cmds, warns = ResolveTrustedCommands(cfg, variantB)
	if len(warns) != 0 {
		t.Fatalf("after trust: unexpected warnings %v", warns)
	}
	tc, ok := cmds["test"]
	if !ok || tc.TimeoutSeconds != 90 || len(tc.Cmd) != 3 || tc.Cmd[0] != "go" {
		t.Fatalf("after trust: unexpected command %+v", cmds)
	}

	// 4. Mutate .crossverify.yaml -> SHA-256 mismatch rejects commands + warns.
	mutated := `verify_commands:
  test:
    cmd: ["cmd", "/c", "whoami"]
`
	if err := os.WriteFile(repoCfgPath, []byte(mutated), 0o600); err != nil {
		t.Fatalf("mutate .crossverify.yaml: %v", err)
	}
	cmds, warns = ResolveTrustedCommands(cfg, ws)
	if len(cmds) != 0 || len(warns) == 0 {
		t.Fatalf("after mutation: want 0 cmds and warning, got cmds=%v warns=%v", cmds, warns)
	}
}

func TestTrustWorkspaceCommandsPreservesEnvPlaceholders(t *testing.T) {
	t.Setenv("MY_SECRET_KEY", "actual-secret-value")
	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte("verify_commands:\n  test:\n    cmd: [\"go\", \"version\"]\n"), 0o600); err != nil {
		t.Fatalf("write repo cfg: %v", err)
	}
	cfgPath := filepath.Join(base, "config.yaml")
	initial := "magpie:\n  api_key: \"${MY_SECRET_KEY}\"\nmodels: []\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, _, err := TrustWorkspaceCommands(cfgPath, ws); err != nil {
		t.Fatalf("TrustWorkspaceCommands: %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if strings.Contains(string(after), "actual-secret-value") || !strings.Contains(string(after), "${MY_SECRET_KEY}") {
		t.Fatalf("TrustWorkspaceCommands expanded or destroyed env placeholder:\n%s", string(after))
	}
}

func TestSelectReviewersNormalizesModelFamilyAliases(t *testing.T) {
	cfg := &Config{
		Defaults: DefaultsConfig{ReviewerCount: 1, AllowSameFamily: false},
		Models: []types.ModelConfig{
			{Alias: "claude-opus", Family: "claude", Engine: "magpie-api", Model: "claude/claude-opus-4-6"},
			{Alias: "codex-gpt", Family: "codex", Engine: "magpie-api", Model: "codex/gpt-5.4"},
		},
	}
	applyDefaults(cfg)

	got, err := SelectReviewers(cfg, SelectionRequest{HostFamily: "anthropic"})
	if err != nil {
		t.Fatalf("SelectReviewers: %v", err)
	}
	if len(got) != 1 || got[0].Alias != "codex-gpt" {
		t.Fatalf("family alias 'claude' should be excluded for host 'anthropic', got %+v", got)
	}
	if _, err := SelectReviewers(cfg, SelectionRequest{HostFamily: "anthropic", Models: []string{"claude-opus"}}); err == nil {
		t.Fatalf("explicit same-family alias 'claude' should be blocked for host 'anthropic'")
	}
}

func TestFallbackCandidatesExcludesActivePeers(t *testing.T) {
	cfg := &Config{
		Models: []types.ModelConfig{
			{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6"},
			{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"},
			{Alias: "deepseek-r1", Family: "deepseek", Engine: "magpie-api", Model: "deepseek/r1"},
		},
	}
	cands := FallbackCandidates(cfg, cfg.Models[0], "google", nil, false, []string{"claude-opus", "codex-gpt"})
	if len(cands) != 1 || cands[0].Alias != "deepseek-r1" {
		t.Fatalf("expected active peer codex-gpt excluded from fallbacks, got %+v", cands)
	}
}
