package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestRawConfigPreservesEnvPlaceholdersAcrossSaveAndResolve(t *testing.T) {
	t.Setenv("CV_OPENAI_KEY", "sk-live-secret-999")
	t.Setenv("CV_MAGPIE_KEY", "magpie-secret-777")

	dir := t.TempDir()
	ws := filepath.Join(dir, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte("verify_commands:\n  test:\n    cmd: [\"go\", \"test\", \"./...\"]\ndeny_globs:\n  - \"secrets/**\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.yaml")
	rawYAML := `magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "${CV_MAGPIE_KEY}"
providers:
  openai_direct:
    type: openai_compat
    base_url: "https://api.openai.com/v1"
    api_key: "${CV_OPENAI_KEY}"
    api_format: openai_responses
    routing_identity: "org-test"
models:
  - alias: gpt-direct
    family: openai
    provider: openai_direct
    model: gpt-5.2
    api_format: openai_responses
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// LoadRaw must NOT expand env vars; Resolve MUST expand on a clone only.
	raw, err := LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw: %v", err)
	}
	if raw.Providers["openai_direct"].APIKey != "${CV_OPENAI_KEY}" {
		t.Fatalf("LoadRaw expanded api_key: %q", raw.Providers["openai_direct"].APIKey)
	}
	resolved, warnings, err := raw.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if resolved.Providers["openai_direct"].APIKey != "sk-live-secret-999" {
		t.Fatalf("resolved openai_direct api_key = %q", resolved.Providers["openai_direct"].APIKey)
	}
	if raw.Providers["openai_direct"].APIKey != "${CV_OPENAI_KEY}" {
		t.Fatalf("Resolve mutated RawConfig placeholder: %q", raw.Providers["openai_direct"].APIKey)
	}

	// TrustWorkspaceCommands saves via RawConfig and must keep placeholders verbatim.
	if _, _, err := TrustWorkspaceCommands(cfgPath, ws); err != nil {
		t.Fatalf("TrustWorkspaceCommands: %v", err)
	}
	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(diskBytes)
	if strings.Contains(diskStr, "sk-live-secret-999") || strings.Contains(diskStr, "magpie-secret-777") {
		t.Fatalf("resolved secret leaked to disk:\n%s", diskStr)
	}
	if !strings.Contains(diskStr, "${CV_OPENAI_KEY}") || !strings.Contains(diskStr, "${CV_MAGPIE_KEY}") {
		t.Fatalf("placeholders lost after Save:\n%s", diskStr)
	}

	// ResolveProjectDenyGlobs must wire RepoConfig.DenyGlobs from .crossverify.yaml.
	globs := ResolveProjectDenyGlobs(resolved, ws)
	found := false
	for _, g := range globs {
		if g == "secrets/**" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected repo .crossverify.yaml deny_globs to be wired, got %v", globs)
	}
}

func TestLegacyMagpiePrecedenceAndAPIFormatValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "conflict.yaml")
	raw := `magpie:
  base_url: "http://127.0.0.1:3425/v1"
providers:
  magpie:
    type: magpie
    base_url: "http://127.0.0.1:9999/v1"
models:
  - alias: m1
    family: openai
    engine: magpie-api
    model: gpt-5
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, warnings, err := LoadWithWarnings(cfgPath)
	if err != nil {
		t.Fatalf("LoadWithWarnings: %v", err)
	}
	if cfg.Providers["magpie"].BaseURL != "http://127.0.0.1:9999/v1" || cfg.Magpie.BaseURL != "http://127.0.0.1:9999/v1" {
		t.Fatalf("providers.magpie must win over legacy magpie block: %+v / %+v", cfg.Providers["magpie"], cfg.Magpie)
	}
	if len(warnings) == 0 {
		t.Fatalf("expected conflict diagnostic warning when magpie.base_url and providers.magpie.base_url differ")
	}
	name, _, err := cfg.ResolveModelProvider(cfg.Models[0])
	if err != nil || name != ProviderTypeMagpie {
		t.Fatalf("expected legacy magpie-api model to resolve to magpie, got %q err=%v", name, err)
	}

	// Invalid APIFormat must fail closed.
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("models:\n  - alias: m\n    family: openai\n    model: gpt\n    api_format: bogus_format\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatalf("expected invalid api_format to fail Load")
	}

	// Ollama resolves zero-cost explicit pricing.
	cfgOllama := &Config{
		Providers: map[string]ProviderConfig{
			"local": {Type: ProviderTypeOllama, BaseURL: "http://127.0.0.1:11434"},
		},
	}
	if pr, ok := cfgOllama.ResolveModelPricing(types.ModelConfig{Alias: "llama", Provider: "local", Model: "llama3.2"}); !ok || pr == nil {
		t.Fatalf("expected ollama model to resolve explicit zero pricing")
	}
}
