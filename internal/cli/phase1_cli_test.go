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
	"strings"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase1CLIModelsMultiProviderJSONAndHuman(t *testing.T) {
	magpieSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer magpieSrv.Close()

	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []any{map[string]any{"name": "qwen2.5-coder:32b"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ollamaSrv.Close()

	openaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "gpt-5.4"}},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer openaiSrv.Close()

	base := t.TempDir()
	cfgPath := filepath.Join(base, "multi_config.yaml")
	cfgYAML := fmt.Sprintf(`providers:
  magpie:
    type: magpie
    base_url: "%s/v1"
    api_key: magpie
  ollama:
    type: ollama
    base_url: "%s"
  openai:
    type: openai_compat
    base_url: "%s/v1"
    api_key: "test-key"
models:
  - alias: claude-opus
    family: anthropic
    provider: magpie
    model: claude/claude-opus-4-6
  - alias: local-qwen
    family: qwen
    provider: ollama
    model: qwen2.5-coder:32b
  - alias: direct-gpt
    family: openai
    provider: openai
    model: gpt-5.4
`, magpieSrv.URL, ollamaSrv.URL, openaiSrv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	// 0. Usage documents `crossverify models`.
	var helpOut, helpErr bytes.Buffer
	if code := Run(context.Background(), []string{"--help"}, strings.NewReader(""), &helpOut, &helpErr); code != 0 {
		t.Fatalf("--help failed: code=%d err=%q", code, helpErr.String())
	}
	if !strings.Contains(helpOut.String(), "crossverify models") {
		t.Fatalf("--help should document crossverify models:\n%s", helpOut.String())
	}

	// 1. JSON output with --providers and --config and --caller-family
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{
		"models", "--config", cfgPath, "--caller-family", "openai", "--providers", "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("models --providers --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected clean stderr for models --json, got %q", errOut.String())
	}
	var resp transport.ModelsResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal models JSON: %v\nraw:\n%s", err, out.String())
	}
	if resp.HostFamily != "openai" {
		t.Fatalf("HostFamily = %q, want %q", resp.HostFamily, "openai")
	}
	if len(resp.Providers) != 3 {
		t.Fatalf("expected 3 providers (magpie, ollama, openai), got %d: %+v", len(resp.Providers), resp.Providers)
	}
	provByName := map[string]types.ProviderStatusInfo{}
	for _, p := range resp.Providers {
		provByName[p.Name] = p
	}
	for _, tc := range []struct {
		name  string
		pType string
		model string
	}{
		{"magpie", "magpie", "claude/claude-opus-4-6"},
		{"ollama", "ollama", "qwen2.5-coder:32b"},
		{"openai", "openai_compat", "gpt-5.4"},
	} {
		p, ok := provByName[tc.name]
		if !ok {
			t.Fatalf("missing provider %q in response: %+v", tc.name, resp.Providers)
		}
		if !p.Reachable || p.Type != tc.pType || len(p.Models) != 1 || p.Models[0] != tc.model {
			t.Fatalf("unexpected provider %q status: %+v", tc.name, p)
		}
	}
	if len(resp.Models) != 3 {
		t.Fatalf("expected 3 configured models, got %d: %+v", len(resp.Models), resp.Models)
	}
	modelByAlias := map[string]transport.ModelStatusInfo{}
	for _, m := range resp.Models {
		modelByAlias[m.Alias] = m
	}
	if m := modelByAlias["claude-opus"]; !m.Eligible || m.ExcludedSameFamily || !m.PresentInMagpie || m.Provider != "magpie" {
		t.Fatalf("unexpected claude-opus status: %+v", m)
	}
	if m := modelByAlias["local-qwen"]; !m.Eligible || m.ExcludedSameFamily || !m.PresentInMagpie || m.Provider != "ollama" {
		t.Fatalf("unexpected local-qwen status: %+v", m)
	}
	if m := modelByAlias["direct-gpt"]; m.Eligible || !m.ExcludedSameFamily || !m.PresentInMagpie || m.Provider != "openai" {
		t.Fatalf("unexpected direct-gpt status (expected excluded same-family): %+v", m)
	}

	// 2. Human-readable output with --providers
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"models", "--config", cfgPath, "--caller-family", "openai", "--providers",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("models --providers human failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	human := out.String()
	for _, want := range []string{
		"Host family: openai",
		"Configured models (3):",
		"claude-opus",
		"local-qwen",
		"direct-gpt",
		"no(same)",
		"Providers (3):",
		"magpie",
		"ollama",
		"openai",
		"openai_compat",
		"online(1)",
	} {
		if !strings.Contains(human, want) {
			t.Fatalf("models human output missing %q:\n%s", want, human)
		}
	}

	// 3. Unexpected positional arg exits 2.
	out.Reset()
	errOut.Reset()
	if badCode := Run(context.Background(), []string{"models", "extra-arg"}, strings.NewReader(""), &out, &errOut); badCode != 2 {
		t.Fatalf("models with positional arg expected exit 2, got %d (err=%q)", badCode, errOut.String())
	}
}

func TestPhase1CLIDoctorMultiProvider(t *testing.T) {
	t.Run("reports_all_configured_providers_and_preserves_magpie_lines", func(t *testing.T) {
		magpieSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
			})
		}))
		defer magpieSrv.Close()

		ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []any{map[string]any{"name": "qwen2.5-coder:32b"}},
			})
		}))
		defer ollamaSrv.Close()

		openaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "gpt-5.4"}},
			})
		}))
		defer openaiSrv.Close()

		base := t.TempDir()
		cfgPath := filepath.Join(base, "doctor_multi.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  magpie:
    type: magpie
    base_url: "%s/v1"
    api_key: magpie
  ollama:
    type: ollama
    base_url: "%s"
  openai:
    type: openai_compat
    base_url: "%s/v1"
    api_key: "test-key"
models:
  - alias: claude-opus
    family: anthropic
    provider: magpie
    model: claude/claude-opus-4-6
  - alias: local-qwen
    family: qwen
    provider: ollama
    model: qwen2.5-coder:32b
  - alias: direct-gpt
    family: openai
    provider: openai
    model: gpt-5.4
`, magpieSrv.URL, ollamaSrv.URL, openaiSrv.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))
		t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor multi-provider failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		got := out.String()
		for _, want := range []string{
			"Magpie URL:",
			"Magpie status: reachable (1 models advertised)",
			"Providers (3 configured):",
			"ollama",
			"openai_compat",
			"available in magpie",
			"available in ollama",
			"available in openai",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("doctor output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("succeeds_with_non_magpie_provider_even_when_magpie_offline", func(t *testing.T) {
		badMagpie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "magpie down")
		}))
		defer badMagpie.Close()

		ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []any{map[string]any{"name": "qwen2.5-coder:32b"}},
			})
		}))
		defer ollamaSrv.Close()

		base := t.TempDir()
		cfgPath := filepath.Join(base, "doctor_ollama_only.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  magpie:
    type: magpie
    base_url: "%s/v1"
    api_key: magpie
  ollama:
    type: ollama
    base_url: "%s"
models:
  - alias: local-qwen
    family: qwen
    provider: ollama
    model: qwen2.5-coder:32b
`, badMagpie.URL, ollamaSrv.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))
		t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"doctor", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("doctor with reachable ollama and unreachable magpie expected exit 0, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), "Magpie status: UNREACHABLE") || !strings.Contains(out.String(), "available in ollama") {
			t.Fatalf("unexpected doctor output:\n%s", out.String())
		}
	})
}

func TestPhase1CLISecretRedactionTextJSONAndOverrideExemption(t *testing.T) {
	const (
		skSentinel     = "sk-proj-TestSentinelOpenAIKey1234567890ABCD"
		ghpSentinel    = "ghp_TestSentinelGitHubToken1234567890"
		akiaSentinel   = "AKIAIOSFODNN7EXAMPLE"
		aizaSentinel   = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"
		bearerSentinel = "SuperSecretBearerToken987654321"
		pemBody        = "MIIEpAIBAAKCAQEA0123456789abcdefSECRETKEY"
		pemSentinel    = "-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----"
		ovrSecret      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		ovrTok         = "ovr_aabbccdd11223344." + ovrSecret
	)
	allForbidden := []string{
		skSentinel, ghpSentinel, akiaSentinel, aizaSentinel, bearerSentinel, pemBody, ovrTok, ovrSecret,
	}

	assertNoSecretLeaks := func(t *testing.T, label, outStr, errStr string) {
		t.Helper()
		combined := outStr + "\n" + errStr
		for _, s := range allForbidden {
			if strings.Contains(combined, s) {
				t.Fatalf("%s leaked sentinel secret %q\nstdout:\n%s\nstderr:\n%s", label, s, outStr, errStr)
			}
		}
	}

	// 1. CLI text error paths scrub sk-*, ghp_*, AKIA*, AIza*, Bearer, and ovr_*.
	t.Run("cli_text_error_paths_scrub_all_secrets", func(t *testing.T) {
		errorCases := [][]string{
			{"badsub-" + skSentinel},
			{"badsub-" + ghpSentinel},
			{"badsub-" + akiaSentinel},
			{"badsub-" + aizaSentinel},
			{"models", "--bad-" + skSentinel},
			{"override", "--action", "Authorization: Bearer " + bearerSentinel + " " + ghpSentinel + " " + akiaSentinel, "--reason", "r"},
			{"audit", "--host-cmd-json", "@" + filepath.Join(t.TempDir(), "missing-"+skSentinel+".json")},
			{"cancel", "--unknown-" + ovrTok},
		}
		for _, args := range errorCases {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), args, strings.NewReader(""), &out, &errOut)
			if code == 0 {
				t.Fatalf("expected non-zero exit for %v", args)
			}
			assertNoSecretLeaks(t, fmt.Sprintf("args=%v", args), out.String(), errOut.String())
			if !strings.Contains(errOut.String(), sandbox.RedactionMarker) && !strings.Contains(errOut.String(), "ovr_[REDACTED]") {
				t.Fatalf("expected redaction marker in stderr for %v, got %q", args, errOut.String())
			}
		}
	})

	// 2. CLI status text AND JSON outputs scrub all provider/PEM/Bearer/ovr secrets while preserving valid JSON.
	t.Run("status_text_and_json_scrub_all_secrets", func(t *testing.T) {
		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "missing_config.yaml"))

		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		const auditID = "aud_phase1_secret_redact"
		if err := store.Save(&persistence.Session{
			AuditID:       auditID,
			Status:        types.JobFailed,
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			LatestVerdict: types.VerdictFail,
			LatestSingle: &types.RoundResult{
				Verdict: types.VerdictFail,
				Summary: "summary leaked " + skSentinel + " and " + akiaSentinel,
				Findings: []types.Finding{{
					ID:                     "F-901",
					Stage:                  3,
					Severity:               types.SeverityCritical,
					Status:                 types.StatusOpen,
					Location:               "secrets.go:10",
					Summary:                "github token " + ghpSentinel + " and google " + aizaSentinel,
					Evidence:               "Authorization: Bearer " + bearerSentinel,
					CounterexampleOrImpact: "private key:\n" + pemSentinel,
					MinimalFix:             "remove " + skSentinel + " and " + ovrTok,
				}},
			},
			Warnings:  []string{"warn " + ghpSentinel + " " + akiaSentinel},
			LastError: "upstream failed with " + skSentinel + " / " + aizaSentinel,
			UpdatedAt: time.Now().UTC(),
			Reviewers: map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("store.Save: %v", err)
		}

		// Text output
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{"status", "--id", auditID}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("status text failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoSecretLeaks(t, "status text", out.String(), errOut.String())
		if !strings.Contains(out.String(), sandbox.RedactionMarker) {
			t.Fatalf("expected %s in status text output:\n%s", sandbox.RedactionMarker, out.String())
		}

		// JSON output
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{"status", "--id", auditID, "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("status --json failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoSecretLeaks(t, "status --json", out.String(), errOut.String())
		var parsed transport.AuditResponse
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("status --json invalid JSON: %v\n%s", err, out.String())
		}
		if parsed.AuditID != auditID || parsed.Report == nil || len(parsed.Report.Findings) != 1 {
			t.Fatalf("unexpected parsed AuditResponse: %+v", parsed)
		}
		if !strings.Contains(parsed.Error, sandbox.RedactionMarker) ||
			!strings.Contains(parsed.Report.Findings[0].Evidence, sandbox.RedactionMarker) ||
			!strings.Contains(parsed.Report.Findings[0].CounterexampleOrImpact, sandbox.RedactionMarker) {
			t.Fatalf("expected redaction markers in parsed JSON fields: %+v", parsed)
		}

		// Direct printAuditResult JSON test for CostLedger and Roles without mutating caller.
		costVal := 1.25
		orig := &transport.AuditResponse{
			AuditID:          "aud_cost_redact",
			Status:           types.JobFailed,
			AuditType:        types.AuditCodeDelivery,
			Roles:            []string{"security-" + skSentinel},
			EstimatedCostUSD: &costVal,
			CostLedger: &types.CostLedgerSnapshot{
				BudgetUSD:            1.0,
				SpentUSD:             1.25,
				BoundViolated:        true,
				BoundViolationReason: "exceeded with " + ghpSentinel + " and " + akiaSentinel,
				Entries: []types.CostEntry{{
					ReservationID: "res-" + aizaSentinel,
					Provider:      "openai",
					Model:         "gpt-5.4",
					Status:        "bound_violated",
				}},
			},
		}
		var costJSON bytes.Buffer
		printAuditResult(&costJSON, orig, true)
		assertNoSecretLeaks(t, "printAuditResult cost json", costJSON.String(), "")
		var parsedCost transport.AuditResponse
		if err := json.Unmarshal(costJSON.Bytes(), &parsedCost); err != nil {
			t.Fatalf("invalid cost JSON: %v\n%s", err, costJSON.String())
		}
		if parsedCost.CostLedger == nil || !strings.Contains(parsedCost.CostLedger.BoundViolationReason, sandbox.RedactionMarker) {
			t.Fatalf("expected redacted CostLedger in JSON: %+v", parsedCost.CostLedger)
		}
		if !strings.Contains(orig.CostLedger.BoundViolationReason, ghpSentinel) {
			t.Fatalf("printAuditResult mutated caller's CostLedger")
		}
	})

	// 3. CLI models --providers text AND JSON redact secrets in provider errors/URLs.
	t.Run("models_providers_text_and_json_scrub_secrets", func(t *testing.T) {
		badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, "invalid key %s and %s and %s", skSentinel, ghpSentinel, akiaSentinel)
		}))
		defer badSrv.Close()

		base := t.TempDir()
		cfgPath := filepath.Join(base, "secret_models.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  magpie:
    type: magpie
    base_url: "%s/path/%s/v1"
    api_key: magpie
models:
  - alias: claude-opus
    family: anthropic
    provider: magpie
    model: claude/claude-opus-4-6
`, badSrv.URL, aizaSentinel)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

		for _, asJSON := range []bool{false, true} {
			args := []string{"models", "--config", cfgPath, "--providers"}
			if asJSON {
				args = append(args, "--json")
			}
			var out, errOut bytes.Buffer
			code := Run(context.Background(), args, strings.NewReader(""), &out, &errOut)
			if code != 0 {
				t.Fatalf("models (json=%v) failed: code=%d out=%q err=%q", asJSON, code, out.String(), errOut.String())
			}
			assertNoSecretLeaks(t, fmt.Sprintf("models json=%v", asJSON), out.String(), errOut.String())
			if !strings.Contains(out.String(), sandbox.RedactionMarker) {
				t.Fatalf("models (json=%v) expected %s in output:\n%s", asJSON, sandbox.RedactionMarker, out.String())
			}
			if asJSON {
				var mr transport.ModelsResponse
				if err := json.Unmarshal(out.Bytes(), &mr); err != nil {
					t.Fatalf("models --json invalid JSON: %v\n%s", err, out.String())
				}
			}
		}
	})

	// 4. Sole intentional exemption: freshly minted override token outputs verbatim while
	//    reason preview STILL scrubs sk-*, ghp_*, AKIA*!
	t.Run("override_issuance_preserves_fresh_token_while_scrubbing_reason", func(t *testing.T) {
		clearOverrideInitEnv(t)
		prevTTY := isInteractiveTerminalHook
		isInteractiveTerminalHook = func(io.Reader) bool { return true }
		t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		authPath := filepath.Join(t.TempDir(), "override_auth.json")
		prevAuthHook := overrideAuthPathHook
		overrideAuthPathHook = func() (string, error) { return authPath, nil }
		t.Cleanup(func() { overrideAuthPathHook = prevAuthHook })

		const pass = "phase1-override-pass-1"
		if err := session.InitHumanOverrideAuth(authPath, pass, time.Now().UTC()); err != nil {
			t.Fatalf("InitHumanOverrideAuth: %v", err)
		}

		repo := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			if gout, gerr := cmd.CombinedOutput(); gerr != nil {
				t.Fatalf("git %v: %v\n%s", args, gerr, string(gout))
			}
		}
		runGit("init", "-b", "main")
		runGit("config", "user.name", "T")
		runGit("config", "user.email", "t@e.com")
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		runGit("add", "app.go")
		runGit("commit", "-m", "init")

		reasonWithSecrets := fmt.Sprintf("hotfix %s %s %s", skSentinel, ghpSentinel, akiaSentinel)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{
			"override", "--action", "push", "--reason", reasonWithSecrets, "--workspace", repo,
		}, strings.NewReader(pass+"\nOVERRIDE\n"), &out, &errOut)
		if code != 0 {
			t.Fatalf("override create failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		assertNoSecretLeaks(t, "override create", out.String(), errOut.String())

		var issuedTok string
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN=") {
				issuedTok = strings.TrimSpace(strings.TrimPrefix(line, "CROSSVERIFY_OVERRIDE_TOKEN="))
				break
			}
		}
		if !strings.HasPrefix(issuedTok, "ovr_") || strings.Contains(issuedTok, "[REDACTED") {
			t.Fatalf("override issuance must preserve freshly minted token verbatim, got %q\nstdout:\n%s", issuedTok, out.String())
		}
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		rec, err := store.VerifyHumanOverrideToken(issuedTok, authPath, time.Now().UTC())
		if err != nil {
			t.Fatalf("VerifyHumanOverrideToken(%q) failed: %v", issuedTok, err)
		}
		if !strings.Contains(out.String(), "Override ID: "+rec.OverrideID+" ") {
			t.Fatalf("expected unredacted Override ID %q in issuance output:\n%s", rec.OverrideID, out.String())
		}

		// Revoke prints the validated public Override ID cleanly.
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{"override", "revoke", "--id", rec.OverrideID}, strings.NewReader(pass+"\n"), &out, &errOut)
		if code != 0 || !strings.Contains(out.String(), "Revoked override "+rec.OverrideID+".") {
			t.Fatalf("override revoke unexpected result: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})
}

func TestPhase1CLILiveProgressAndNewFlags(t *testing.T) {
	t.Run("progress_callback_throttles_redacts_and_stops_cleanly", func(t *testing.T) {
		var errBuf bytes.Buffer
		cb, stop := newCLIProgressCallback(&errBuf, 40*time.Millisecond)

		// First event emits immediately and scrubs secrets.
		cb(types.ProgressSnapshot{
			Round:    1,
			Turn:     1,
			MaxTurns: 10,
			Activity: "querying with sk-proj-ProgressSecretKey1234567890ABCD",
		})
		// Immediate burst within throttle interval is dropped.
		cb(types.ProgressSnapshot{
			Round:    1,
			Turn:     2,
			MaxTurns: 10,
			Activity: "burst dropped",
		})
		time.Sleep(50 * time.Millisecond)
		// Event after interval emits.
		cb(types.ProgressSnapshot{
			Round:    1,
			Turn:     3,
			MaxTurns: 10,
			Activity: "running tool read_file",
		})
		// After stop(), no further writes occur.
		stop()
		cb(types.ProgressSnapshot{
			Round:    1,
			Turn:     4,
			MaxTurns: 10,
			Activity: "after stop ignored",
		})

		got := errBuf.String()
		if strings.Contains(got, "sk-proj-ProgressSecretKey1234567890ABCD") {
			t.Fatalf("progress output leaked secret: %q", got)
		}
		if !strings.Contains(got, "[round 1 turn 1/10] querying with "+sandbox.RedactionMarker) {
			t.Fatalf("expected first progress line with redacted secret, got %q", got)
		}
		if strings.Contains(got, "burst dropped") {
			t.Fatalf("expected throttled burst line to be dropped, got %q", got)
		}
		if !strings.Contains(got, "[round 1 turn 3/10] running tool read_file") {
			t.Fatalf("expected post-interval progress line, got %q", got)
		}
		if strings.Contains(got, "after stop ignored") {
			t.Fatalf("expected post-stop progress line to be ignored, got %q", got)
		}
	})

	t.Run("audit_reverify_cancel_flags_and_live_progress_mode", func(t *testing.T) {
		var r2Calls int
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/models" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []any{map[string]any{"id": "codex/gpt-5.4"}},
				})
				return
			}
			body, _ := io.ReadAll(r.Body)
			bodyStr := string(body)
			if strings.Contains(bodyStr, "Adversarial Re-Verification Round") {
				r2Calls++
				if r2Calls == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"choices": []any{map[string]any{"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":       "tc2",
								"type":     "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
							}},
						}}},
						"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"fixed in round 2","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Check app","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:1","summary":"fixed","evidence":"app.go:1","counterexample_or_impact":"resolved"}]}`,
					}}},
					"usage": map[string]any{"prompt_tokens": 60, "completion_tokens": 20, "total_tokens": 80},
				})
				return
			}
			if !strings.Contains(bodyStr, `"role":"tool"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "tc1",
							"type":     "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
						}},
					}}},
					"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"needs fix","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Check app","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"issue","evidence":"app.go:1","counterexample_or_impact":"impact"}]}`,
				}}},
				"usage": map[string]any{"prompt_tokens": 60, "completion_tokens": 20, "total_tokens": 80},
			})
		}))
		defer mock.Close()

		base := t.TempDir()
		ws := filepath.Join(base, "repo")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}

		cfgPath := filepath.Join(base, "config.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  magpie:
    type: magpie
    base_url: "%s/v1"
    api_key: magpie
    billing_overhead_multiplier: 1.0
    fallback_pricing_per_1m:
      input_per_1m: 1.0
      output_per_1m: 2.0
models:
  - alias: codex-gpt
    family: openai
    provider: magpie
    model: codex/gpt-5.4
`, mock.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

		// 1. Non-JSON audit emits live progress lines to stderr and prints Roles to stdout.
		var out, errOut bytes.Buffer
		code := Run(context.Background(), []string{
			"audit",
			"--workspace", ws,
			"--objective", "Check app",
			"--caller-family", "google",
			"--roles", "security_reviewer",
			"--cost-budget", "5.0",
			"--idempotency-key", "phase1-cli-audit-1",
			"--host-cmd-json", `{"command":"go test ./...","exit_code":0,"output":"ok"}`,
		}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("non-JSON audit failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		if !strings.Contains(errOut.String(), "[round 1 turn ") {
			t.Fatalf("expected live progress update on stderr when !jsonOut, got stderr=%q", errOut.String())
		}
		if !strings.Contains(out.String(), "Roles: security_reviewer") {
			t.Fatalf("expected Roles line in text audit output, got stdout=%q", out.String())
		}

		// 2. Replaying the same --idempotency-key with --json returns pure JSON and same AuditID.
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{
			"audit",
			"--workspace", ws,
			"--objective", "Check app",
			"--caller-family", "google",
			"--roles", "security_reviewer",
			"--cost-budget", "5.0",
			"--idempotency-key", "phase1-cli-audit-1",
			"--host-cmd-json", `{"command":"go test ./...","exit_code":0,"output":"ok"}`,
			"--json",
		}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("idempotent JSON audit failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), "[round ") {
			t.Fatalf("--json audit must not emit progress lines to stderr, got %q", errOut.String())
		}
		var r1 transport.AuditResponse
		if err := json.Unmarshal(out.Bytes(), &r1); err != nil {
			t.Fatalf("audit --json output is not pure valid JSON: %v\nstdout=%q", err, out.String())
		}
		if r1.AuditID == "" || r1.Verdict != types.VerdictFail {
			t.Fatalf("unexpected audit response: %+v", r1)
		}

		// 3. Non-JSON reverify accepts --cost-budget and --idempotency-key and streams live progress to stderr.
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{
			"reverify",
			"--id", r1.AuditID,
			"--response", "fixed F-001",
			"--cost-budget", "10.0",
			"--idempotency-key", "phase1-cli-rev-1",
			"--host-cmd-json", `{"command":"go test ./...","exit_code":0,"output":"ok"}`,
		}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("reverify failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		if !strings.Contains(errOut.String(), "[round 2 turn ") {
			t.Fatalf("expected live progress update on stderr for non-JSON reverify, got stderr=%q", errOut.String())
		}
		if !strings.Contains(out.String(), "Verdict: PASS") {
			t.Fatalf("expected PASS verdict in reverify stdout, got %q", out.String())
		}

		// 4. Cancel accepts --attempt-id and --idempotency-key and --json.
		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), []string{
			"cancel",
			"--id", r1.AuditID,
			"--attempt-id", "att_nonexistent",
			"--idempotency-key", "phase1-cli-cancel-1",
			"--json",
		}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("cancel failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		var cancelResp transport.AuditResponse
		if err := json.Unmarshal(out.Bytes(), &cancelResp); err != nil {
			t.Fatalf("cancel --json invalid JSON: %v\nstdout=%q", err, out.String())
		}
		if cancelResp.AuditID != r1.AuditID {
			t.Fatalf("cancel response AuditID = %q, want %q", cancelResp.AuditID, r1.AuditID)
		}
	})
}
