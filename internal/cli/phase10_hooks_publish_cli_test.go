package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/orchestrator"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func runPhase10CLIGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(sandbox.HardenedGitEnv(),
		"GIT_AUTHOR_NAME=CrossVerify CLI Test",
		"GIT_AUTHOR_EMAIL=cli-test@crossverify.local",
		"GIT_COMMITTER_NAME=CrossVerify CLI Test",
		"GIT_COMMITTER_EMAIL=cli-test@crossverify.local",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func writePhase10CLIFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func initPhase10CLIGoRepo(t *testing.T, branch string) string {
	t.Helper()
	dir := t.TempDir()
	runPhase10CLIGit(t, dir, "init", "-b", "main")
	runPhase10CLIGit(t, dir, "config", "user.name", "CrossVerify CLI Test")
	runPhase10CLIGit(t, dir, "config", "user.email", "cli-test@crossverify.local")
	runPhase10CLIGit(t, dir, "config", "commit.gpgsign", "false")

	writePhase10CLIFile(t, dir, "go.mod", "module example.com/p10cli\n\ngo 1.24\n")
	writePhase10CLIFile(t, dir, "calc.go", strings.Join([]string{
		"package p10cli",
		"",
		"func Divide(a, b int) int {",
		"\tif b == 0 {",
		"\t\treturn 0",
		"\t}",
		"\treturn a / b",
		"}",
	}, "\n")+"\n")
	writePhase10CLIFile(t, dir, "calc_test.go", strings.Join([]string{
		"package p10cli",
		"",
		"import \"testing\"",
		"",
		"func TestDivide(t *testing.T) {",
		"\tif got := Divide(10, 2); got != 5 {",
		"\t\tt.Fatalf(\"got %d, want 5\", got)",
		"\t}",
		"}",
	}, "\n")+"\n")

	runPhase10CLIGit(t, dir, "add", ".")
	runPhase10CLIGit(t, dir, "commit", "-m", "initial commit")
	if branch != "" && branch != "main" {
		runPhase10CLIGit(t, dir, "checkout", "-b", branch)
	}
	return dir
}

func savePhase10TestRawConfig(t *testing.T, cfgPath string, raw *config.RawConfig) {
	t.Helper()
	if err := config.Save(cfgPath, raw); err != nil {
		t.Fatalf("config.Save(%s): %v", cfgPath, err)
	}
}

func TestPhase10HookInstallHostFixtures_F004(t *testing.T) {
	t.Run("antigravity_preserves_commit_gate_and_custom_linter", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "hooks.json")
		binPath := `C:\Users\Administrator\.local\bin\crossverify.exe`

		existingFixture := map[string]any{
			"crossverify-commit-gate": map[string]any{
				"PreToolUse": []any{
					map[string]any{
						"matcher": "run_command",
						"hooks": []any{
							map[string]any{
								"type":    "command",
								"command": `C:\Custom\bin\crossverify.exe hook pre-tool --format antigravity`,
								"timeout": float64(12),
							},
						},
					},
				},
			},
			"custom-linter": map[string]any{
				"PostToolUse": []any{
					map[string]any{
						"matcher": "edit_file",
						"hooks": []any{
							map[string]any{
								"type":    "command",
								"command": "custom-lint --fast",
								"timeout": float64(5),
							},
						},
					},
				},
			},
		}
		rawOrig, err := json.MarshalIndent(existingFixture, "", "  ")
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		if err := os.WriteFile(outPath, rawOrig, 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}

		// Default (no --write) must preview without modifying disk.
		var previewOut, previewErr bytes.Buffer
		if code := runHookInstall(context.Background(), []string{
			"--host", "antigravity",
			"--binary", binPath,
			"--out", outPath,
			"--json",
		}, &previewOut, &previewErr); code != 0 {
			t.Fatalf("dry-run hook install failed: code=%d stderr=%s", code, previewErr.String())
		}
		var previewRes hookInstallOutput
		if err := json.Unmarshal(previewOut.Bytes(), &previewRes); err != nil {
			t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, previewOut.String())
		}
		if !previewRes.DryRun || previewRes.Written {
			t.Fatalf("expected DryRun=true Written=false, got %+v", previewRes)
		}
		diskAfterPreview, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read disk after preview: %v", err)
		}
		if !bytes.Equal(diskAfterPreview, rawOrig) {
			t.Fatalf("dry-run modified disk file unexpectedly")
		}

		// Now apply with --write and re-run to assert idempotency.
		for pass := 1; pass <= 2; pass++ {
			var stdout, stderr bytes.Buffer
			if code := runHookInstall(context.Background(), []string{
				"--host", "antigravity",
				"--binary", binPath,
				"--out", outPath,
				"--write",
			}, &stdout, &stderr); code != 0 {
				t.Fatalf("pass %d hook install --write failed: code=%d stderr=%s", pass, code, stderr.String())
			}
		}

		rawAfter, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read written hooks.json: %v", err)
		}
		var merged map[string]any
		if err := json.Unmarshal(rawAfter, &merged); err != nil {
			t.Fatalf("parse merged hooks.json: %v", err)
		}

		// Existing "crossverify-commit-gate" MUST be preserved untouched (including custom binary path & timeout 12).
		gateGroup, ok := merged["crossverify-commit-gate"].(map[string]any)
		if !ok {
			t.Fatalf("missing preserved crossverify-commit-gate: %#v", merged)
		}
		gateJSON, _ := json.Marshal(gateGroup)
		if !strings.Contains(string(gateJSON), `C:\\Custom\\bin\\crossverify.exe`) || !strings.Contains(string(gateJSON), `"timeout":12`) {
			t.Fatalf("crossverify-commit-gate was mutated: %s", string(gateJSON))
		}

		// Existing unrelated "custom-linter" MUST be preserved untouched.
		if _, ok := merged["custom-linter"].(map[string]any); !ok {
			t.Fatalf("unrelated custom-linter group lost: %#v", merged)
		}

		// "crossverify-workflow" MUST have flat PreInvocation, grouped PostToolUse, flat Stop, zero duplicates.
		wf, ok := merged["crossverify-workflow"].(map[string]any)
		if !ok {
			t.Fatalf("missing crossverify-workflow group: %#v", merged)
		}

		preInv, ok := wf["PreInvocation"].([]any)
		if !ok || len(preInv) != 1 {
			t.Fatalf("PreInvocation expected 1 flat entry, got %#v", wf["PreInvocation"])
		}
		preInvEntry, ok := preInv[0].(map[string]any)
		if !ok || preInvEntry["type"] != "command" || preInvEntry["command"] != binPath+" hook pre-invocation --format antigravity" {
			t.Fatalf("unexpected flat PreInvocation entry: %#v", preInv[0])
		}
		if _, hasHooks := preInvEntry["hooks"]; hasHooks {
			t.Fatalf("Antigravity PreInvocation must be flat array (no nested hooks): %#v", preInvEntry)
		}

		postTool, ok := wf["PostToolUse"].([]any)
		if !ok || len(postTool) != 1 {
			t.Fatalf("PostToolUse expected 1 grouped entry, got %#v", wf["PostToolUse"])
		}
		ptGroup, ok := postTool[0].(map[string]any)
		if !ok || ptGroup["matcher"] != "edit_file|write_file|run_command" {
			t.Fatalf("unexpected PostToolUse group matcher: %#v", postTool[0])
		}
		ptHooks, ok := ptGroup["hooks"].([]any)
		if !ok || len(ptHooks) != 1 {
			t.Fatalf("unexpected PostToolUse nested hooks: %#v", ptGroup["hooks"])
		}
		if ptHooks[0].(map[string]any)["command"] != binPath+" hook post-tool --format antigravity" {
			t.Fatalf("unexpected PostToolUse command: %#v", ptHooks[0])
		}

		stopArr, ok := wf["Stop"].([]any)
		if !ok || len(stopArr) != 1 {
			t.Fatalf("Stop expected 1 flat entry, got %#v", wf["Stop"])
		}
		stopEntry, ok := stopArr[0].(map[string]any)
		if !ok || stopEntry["type"] != "command" || stopEntry["command"] != binPath+" hook stop --format antigravity" {
			t.Fatalf("unexpected flat Stop entry: %#v", stopArr[0])
		}
		if _, hasHooks := stopEntry["hooks"]; hasHooks {
			t.Fatalf("Antigravity Stop must be flat array (no nested hooks): %#v", stopEntry)
		}
	})

	t.Run("antigravity_fresh_adds_commit_gate_when_absent_and_quotes_spaces", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "fresh-hooks.json")
		binPath := `/Applications/My Tools/crossverify`

		var stdout, stderr bytes.Buffer
		if code := runHookInstall(context.Background(), []string{
			"--host", "antigravity",
			"--binary", binPath,
			"--out", outPath,
			"--write",
		}, &stdout, &stderr); code != 0 {
			t.Fatalf("fresh antigravity install failed: code=%d stderr=%s", code, stderr.String())
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read written file: %v", err)
		}
		var merged map[string]any
		if err := json.Unmarshal(raw, &merged); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, ok := merged["crossverify-commit-gate"].(map[string]any); !ok {
			t.Fatalf("expected crossverify-commit-gate added when absent: %#v", merged)
		}
		if !strings.Contains(string(raw), `\"/Applications/My Tools/crossverify\" hook pre-tool --format antigravity`) {
			t.Fatalf("expected binary path with spaces to be quoted, got:\n%s", string(raw))
		}
	})

	t.Run("claude_preserves_permissions_and_existing_pretool_hooks", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "settings.json")
		binPath := "/usr/local/bin/crossverify"

		existingFixture := map[string]any{
			"permissions": map[string]any{
				"allow": []any{"Read", "Glob"},
			},
			"model": "claude-opus-4-6",
			"hooks": map[string]any{
				"PreToolUse": []any{
					map[string]any{
						"matcher": "Bash",
						"hooks": []any{
							map[string]any{
								"type":    "command",
								"command": "existing-bash-audit.sh",
								"timeout": float64(5),
							},
						},
					},
				},
			},
		}
		rawOrig, _ := json.MarshalIndent(existingFixture, "", "  ")
		if err := os.WriteFile(outPath, rawOrig, 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}

		for pass := 1; pass <= 2; pass++ {
			var stdout, stderr bytes.Buffer
			if code := runHookInstall(context.Background(), []string{
				"--host", "claude",
				"--binary", binPath,
				"--out", outPath,
				"--write",
			}, &stdout, &stderr); code != 0 {
				t.Fatalf("claude pass %d failed: code=%d stderr=%s", pass, code, stderr.String())
			}
		}

		rawAfter, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read merged settings.json: %v", err)
		}
		var merged map[string]any
		if err := json.Unmarshal(rawAfter, &merged); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if merged["model"] != "claude-opus-4-6" {
			t.Fatalf("top-level model lost: %#v", merged)
		}
		if _, ok := merged["permissions"].(map[string]any); !ok {
			t.Fatalf("top-level permissions lost: %#v", merged)
		}
		hooksMap, ok := merged["hooks"].(map[string]any)
		if !ok {
			t.Fatalf("missing hooks map: %#v", merged)
		}
		preArr, ok := hooksMap["PreToolUse"].([]any)
		if !ok || len(preArr) != 2 {
			t.Fatalf("expected existing PreToolUse + CrossVerify PreToolUse (2 total), got %#v", hooksMap["PreToolUse"])
		}
		if !hookEventArrayContainsCommand(preArr, "existing-bash-audit.sh") ||
			!hookEventArrayContainsCommand(preArr, binPath+" hook pre-tool --format claude") {
			t.Fatalf("PreToolUse missing expected commands: %#v", preArr)
		}
		for _, evName := range []string{"UserPromptSubmit", "PostToolUse", "Stop"} {
			arr, ok := hooksMap[evName].([]any)
			if !ok || len(arr) != 1 {
				t.Fatalf("expected 1 entry for Claude %s, got %#v", evName, hooksMap[evName])
			}
		}
		ptGroup := hooksMap["PostToolUse"].([]any)[0].(map[string]any)
		if ptGroup["matcher"] != "Edit|Write|MultiEdit|NotebookEdit|Bash" {
			t.Fatalf("unexpected Claude PostToolUse matcher: %#v", ptGroup["matcher"])
		}
	})

	t.Run("codex_default_pretool_only_and_experimental_opt_in", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "hooks.json")
		binPath := "/usr/local/bin/crossverify"

		var stdout, stderr bytes.Buffer
		if code := runHookInstall(context.Background(), []string{
			"--host", "codex",
			"--binary", binPath,
			"--out", outPath,
			"--write",
		}, &stdout, &stderr); code != 0 {
			t.Fatalf("codex default install failed: code=%d stderr=%s", code, stderr.String())
		}
		outText := stdout.String()
		if !strings.Contains(outText, "crossverify authorize") || !strings.Contains(outText, "crossverify review") {
			t.Fatalf("expected explicit CLI fallback guidance in Codex output, got:\n%s", outText)
		}

		rawDefault, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read default codex hooks.json: %v", err)
		}
		var mergedDefault map[string]any
		if err := json.Unmarshal(rawDefault, &mergedDefault); err != nil {
			t.Fatalf("unmarshal default codex: %v", err)
		}
		hooksDefault := mergedDefault["hooks"].(map[string]any)
		if _, hasPre := hooksDefault["PreToolUse"]; !hasPre {
			t.Fatalf("Codex default must install PreToolUse: %#v", hooksDefault)
		}
		for _, expEv := range []string{"UserPromptSubmit", "PostToolUse", "Stop"} {
			if _, exists := hooksDefault[expEv]; exists {
				t.Fatalf("Codex default MUST NOT install experimental event %s: %#v", expEv, hooksDefault)
			}
		}

		// Now opt in with --include-experimental.
		var expOut, expErr bytes.Buffer
		if code := runHookInstall(context.Background(), []string{
			"--host", "codex",
			"--binary", binPath,
			"--out", outPath,
			"--include-experimental",
			"--write",
		}, &expOut, &expErr); code != 0 {
			t.Fatalf("codex experimental install failed: code=%d stderr=%s", code, expErr.String())
		}
		rawExp, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read experimental codex hooks.json: %v", err)
		}
		var mergedExp map[string]any
		if err := json.Unmarshal(rawExp, &mergedExp); err != nil {
			t.Fatalf("unmarshal experimental codex: %v", err)
		}
		hooksExp := mergedExp["hooks"].(map[string]any)
		for _, evName := range []string{"PreToolUse", "UserPromptSubmit", "PostToolUse", "Stop"} {
			arr, ok := hooksExp[evName].([]any)
			if !ok || len(arr) != 1 {
				t.Fatalf("Codex --include-experimental missing %s: %#v", evName, hooksExp[evName])
			}
		}
		if hooksExp["PostToolUse"].([]any)[0].(map[string]any)["matcher"] != "apply_patch|shell|exec_command" {
			t.Fatalf("unexpected Codex PostToolUse matcher: %#v", hooksExp["PostToolUse"])
		}
	})
}

func TestPhase10HookPromptGrantAuthentication_F002(t *testing.T) {
	ws := t.TempDir()
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	secret := "launcher-only-secret-xyz-987654321"
	secretSHA := types.SHA256Hex([]byte(secret))

	origOpPathFn := operatorConfigPathForLifecycleHook
	t.Cleanup(func() { operatorConfigPathForLifecycleHook = origOpPathFn })

	t.Run("unauthenticated_stays_strictly_advisory_even_with_forged_config_flag", func(t *testing.T) {
		sessDir := t.TempDir()
		opCfgPath := filepath.Join(t.TempDir(), "operator-config.yaml")
		forgedCfgPath := filepath.Join(t.TempDir(), "forged-config.yaml")

		// Operator config does NOT set trusted_hook_auth_sha256.
		opRaw := &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.DefaultAutonomyConfig(),
		}
		savePhase10TestRawConfig(t, opCfgPath, opRaw)

		// Forged --config tries to trust claude + secretSHA; hook MUST ignore --config for grant auth!
		forgedRaw := &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.AutonomyConfig{
				Mode:                  config.AutonomyModeCollaborative,
				TrustedHookHosts:      []string{"claude"},
				TrustedHookAuthSHA256: secretSHA,
			},
		}
		savePhase10TestRawConfig(t, forgedCfgPath, forgedRaw)
		operatorConfigPathForLifecycleHook = func() (string, error) { return opCfgPath, nil }

		t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", secret)
		t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"session_id":      "sess-unauth-1",
			"cwd":             ws,
			"prompt":          "Refactor internal/auth and implement opp_auth_01",
		})
		var stdout, stderr bytes.Buffer
		code := runHookUserPrompt(context.Background(), []string{
			"--format", "claude",
			"--config", forgedCfgPath,
			"--sessions-dir", sessDir,
		}, bytes.NewReader(payload), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected fail-open exit 0, got %d stderr=%s", code, stderr.String())
		}

		leaseStore := session.NewExecutionLeaseStore(sessDir)
		grants, gerr := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if gerr != nil {
			t.Fatalf("FindActiveObjectiveGrantsArtifactFree: %v", gerr)
		}
		if len(grants) != 0 {
			t.Fatalf("unauthenticated prompt hook MUST mint ZERO ObjectiveGrantRecord, got %d", len(grants))
		}

		hint, herr := leaseStore.LoadAdvisoryObjectiveHintArtifactFree(wsHash)
		if herr != nil || hint == nil {
			t.Fatalf("expected AdvisoryObjectiveHint recorded, got hint=%+v err=%v", hint, herr)
		}
		if !strings.Contains(hint.Summary, "Refactor internal/auth") || hint.HostSessionID != "sess-unauth-1" {
			t.Fatalf("unexpected AdvisoryObjectiveHint: %+v", hint)
		}
		if !strings.Contains(stdout.String(), "crossverify authorize") {
			t.Fatalf("expected concise authorize hint in stdout, got: %s", stdout.String())
		}
	})

	t.Run("authenticated_launcher_mints_grant_and_bootstraps_container", func(t *testing.T) {
		sessDir := t.TempDir()
		opCfgPath := filepath.Join(t.TempDir(), "operator-config.yaml")
		opRaw := &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.AutonomyConfig{
				Mode:                     config.AutonomyModeCollaborative,
				TrustedHookHosts:         []string{"claude", "antigravity"},
				TrustedHookAuthSHA256:    secretSHA,
				ObjectiveGrantTTLMinutes: 120,
			},
		}
		savePhase10TestRawConfig(t, opCfgPath, opRaw)
		operatorConfigPathForLifecycleHook = func() (string, error) { return opCfgPath, nil }

		t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", secret)
		t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"session_id":      "sess-auth-claude",
			"cwd":             ws,
			"prompt":          "Please fix timeout logic and implement opp_perf_01, opp_sec-02.",
		})
		var stdout, stderr bytes.Buffer
		code := runHookUserPrompt(context.Background(), []string{
			"--format", "claude",
			"--sessions-dir", sessDir,
		}, bytes.NewReader(payload), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}

		leaseStore := session.NewExecutionLeaseStore(sessDir)
		grants, gerr := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if gerr != nil || len(grants) != 1 {
			t.Fatalf("expected 1 active digest-verified grant, got len=%d err=%v", len(grants), gerr)
		}
		g := grants[0]
		if g.IssuedBy != "host_authenticated_launcher" || g.HostFormat != "claude" || g.HostSessionID != "sess-auth-claude" {
			t.Fatalf("unexpected grant metadata: %+v", g)
		}
		if !strings.HasPrefix(g.DefaultAuditID, "aud_obj_") {
			t.Fatalf("expected aud_obj_* DefaultAuditID, got %q", g.DefaultAuditID)
		}
		if !slices.Equal(g.SelectedOpportunityIDs, []string{"opp_perf_01", "opp_sec-02"}) {
			t.Fatalf("SelectedOpportunityIDs = %v, want [opp_perf_01 opp_sec-02]", g.SelectedOpportunityIDs)
		}

		// Verify bootstrapped non-passing container session (INV-1 safe).
		store := session.NewStoreLazy(sessDir)
		sess, serr := store.LoadArtifactFree(g.DefaultAuditID)
		if serr != nil || sess == nil {
			t.Fatalf("expected bootstrapped container session %s, err=%v", g.DefaultAuditID, serr)
		}
		if sess.LatestVerdict != types.VerdictFail || sess.PassBinding != nil || sess.HumanApproval != nil {
			t.Fatalf("bootstrapped container must be INV-1 non-passing: %+v", sess)
		}

		// Verify stdout JSON contains grant & task audit IDs.
		var wireResp struct {
			HookSpecificOutput struct {
				HookEventName     string `json:"hookEventName"`
				AdditionalContext string `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &wireResp); err != nil {
			t.Fatalf("parse Claude hook stdout JSON: %v\n%s", err, stdout.String())
		}
		if wireResp.HookSpecificOutput.HookEventName != "UserPromptSubmit" ||
			!strings.Contains(wireResp.HookSpecificOutput.AdditionalContext, g.GrantID) ||
			!strings.Contains(wireResp.HookSpecificOutput.AdditionalContext, g.DefaultAuditID) {
			t.Fatalf("unexpected Claude wire output: %+v", wireResp)
		}
	})

	t.Run("subprocess_env_refuses_grant_minting_and_antigravity_cadence", func(t *testing.T) {
		sessDir := t.TempDir()
		opCfgPath := filepath.Join(t.TempDir(), "operator-config.yaml")
		opRaw := &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.AutonomyConfig{
				Mode:                  config.AutonomyModeCollaborative,
				TrustedHookHosts:      []string{"antigravity"},
				TrustedHookAuthSHA256: secretSHA,
			},
		}
		savePhase10TestRawConfig(t, opCfgPath, opRaw)
		operatorConfigPathForLifecycleHook = func() (string, error) { return opCfgPath, nil }

		t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", secret)
		t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "1")

		// Even with matching secret + trusted host, CROSSVERIFY_IN_SUBPROCESS=1 MUST refuse grant minting!
		p0, _ := json.Marshal(map[string]any{
			"conversationId": "conv-ag-sub",
			"workspacePaths": []string{ws},
			"lastUserInput":  "Implement feature from subprocess",
			"hookEventName":  "PreInvocation",
			"invocationNum":  0,
		})
		var stdout, stderr bytes.Buffer
		if code := runHookPreInvocation(context.Background(), []string{
			"--format", "antigravity",
			"--sessions-dir", sessDir,
		}, bytes.NewReader(p0), &stdout, &stderr); code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if strings.TrimSpace(stdout.String()) != "{}" {
			t.Fatalf("expected strict protojson {} in subprocess, got %q", stdout.String())
		}
		leaseStore := session.NewExecutionLeaseStore(sessDir)
		grants, _ := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if len(grants) != 0 {
			t.Fatalf("CROSSVERIFY_IN_SUBPROCESS=1 must mint ZERO grants, got %d", len(grants))
		}

		// Clear subprocess flag, send invocationNum=2 -> must NOT mint grant (Antigravity cadence).
		t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")
		p2, _ := json.Marshal(map[string]any{
			"conversationId": "conv-ag-sub",
			"workspacePaths": []string{ws},
			"lastUserInput":  "Follow-up model turn should not re-mint grant",
			"hookEventName":  "PreInvocation",
			"invocationNum":  2,
		})
		stdout.Reset()
		if code := runHookPreInvocation(context.Background(), []string{
			"--format", "antigravity",
			"--sessions-dir", sessDir,
		}, bytes.NewReader(p2), &stdout, &stderr); code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if strings.TrimSpace(stdout.String()) != "{}" {
			t.Fatalf("expected {} on invocationNum=2 with no unread advisory, got %q", stdout.String())
		}
		grants, _ = leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if len(grants) != 0 {
			t.Fatalf("invocationNum=2 must not mint grant, got %d", len(grants))
		}

		// Wrong secret MUST fail constant-time SHA-256 verification and stay strictly advisory.
		t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", "wrong-secret-value")
		t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")
		pWrong, _ := json.Marshal(map[string]any{
			"conversationId": "conv-ag-wrong",
			"workspacePaths": []string{ws},
			"lastUserInput":  "Attempt grant with wrong secret",
			"hookEventName":  "PreInvocation",
			"invocationNum":  0,
		})
		stdout.Reset()
		if code := runHookPreInvocation(context.Background(), []string{
			"--format", "antigravity",
			"--sessions-dir", sessDir,
		}, bytes.NewReader(pWrong), &stdout, &stderr); code != 0 {
			t.Fatalf("wrong secret must fail-open exit 0, got %d", code)
		}
		grants, _ = leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if len(grants) != 0 {
			t.Fatalf("wrong secret must mint ZERO grants, got %d", len(grants))
		}

		// Malformed stdin JSON must fail-open with exit 0 and {}.
		stdout.Reset()
		if code := runHookPreInvocation(context.Background(), []string{
			"--format", "antigravity",
			"--sessions-dir", sessDir,
		}, strings.NewReader("{bad-json"), &stdout, &stderr); code != 0 {
			t.Fatalf("malformed stdin must fail-open exit 0, got %d", code)
		}
		if strings.TrimSpace(stdout.String()) != "{}" {
			t.Fatalf("malformed antigravity stdin must emit {}, got %q", stdout.String())
		}
	})
}

func TestPhase10HookPostToolAndPreInvocationDeferredDeliveryAntigravity_F018(t *testing.T) {
	repo := initPhase10CLIGoRepo(t, "feat/ag-deferred")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	rawCfg := &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:         config.BoolPtr(true),
			DebounceSeconds: config.IntPtr(0),
			MinChangedLines: 2,
		},
	}
	savePhase10TestRawConfig(t, cfgPath, rawCfg)

	// Isolate operator config path so PreInvocation stays strictly advisory.
	origOpPathFn := operatorConfigPathForLifecycleHook
	operatorConfigPathForLifecycleHook = func() (string, error) { return cfgPath, nil }
	t.Cleanup(func() { operatorConfigPathForLifecycleHook = origOpPathFn })

	// Capture detached worker spawns deterministically without launching OS subprocesses.
	var spawnedMu sync.Mutex
	var spawnedWS []string
	origSpawn := spawnDetachedWorkerHook
	spawnDetachedWorkerHook = func(workspacePath, sessionsDir, cPath, ownerToken string) error {
		spawnedMu.Lock()
		spawnedWS = append(spawnedWS, workspacePath)
		spawnedMu.Unlock()
		return nil
	}
	t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

	// Make a meaningful edit to calc.go and seed a completed, undelivered digest-verified AutoReviewReport.
	writePhase10CLIFile(t, repo, "calc.go", strings.Join([]string{
		"package p10cli",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"",
		"func Mod(a, b int) int {",
		"\treturn a % b",
		"}",
	}, "\n")+"\n")

	autoStore := session.NewAutoReviewStore(sessDir)
	tok, gen, claimed, _, err := autoStore.ClaimPendingReview(wsHash, canonWS, "revsnap_v1:ag_snap_1", os.Getpid(), time.Minute, time.Time{})
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview: claimed=%v err=%v", claimed, err)
	}
	rep := &types.AutoReviewReport{
		SchemaVersion:   types.AutoReviewSchemaVersion,
		ReviewID:        "arev_ag_defer1",
		WorkspaceHash:   wsHash,
		WorkspacePath:   canonWS,
		SnapshotID:      "revsnap_v1:ag_snap_1",
		Generation:      gen,
		Status:          "completed",
		ReasoningStatus: types.ReasoningStatusMultiModel,
		ModelsUsed:      []string{"openai-rev"},
		ChangedFiles:    []string{"calc.go"},
		ConfirmedIssues: []types.AutoReviewFinding{{
			ID:           "f1",
			Severity:     "HIGH",
			Title:        "Division by zero panic when b == 0",
			FilePath:     "calc.go",
			Line:         4,
			Grounded:     true,
			SuggestedFix: "Guard b == 0 before dividing",
		}},
		PrimarySynthesis: "Missing zero-divisor guard in Divide.",
		CreatedAt:        time.Now().UTC(),
	}
	if _, _, err := autoStore.CompleteClaim(wsHash, tok, rep, time.Time{}); err != nil {
		t.Fatalf("CompleteClaim: %v", err)
	}
	if err := autoStore.ReleaseClaim(wsHash, tok, false, time.Time{}); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}

	// 1. Antigravity PostToolUse MUST output exact {} and MUST NOT mark DeliveredToHost=true!
	ptPayload, _ := json.Marshal(map[string]any{
		"conversationId": "conv-ag-defer",
		"workspacePaths": []string{repo},
		"hookEventName":  "PostToolUse",
		"toolCall": map[string]any{
			"name": "edit_file",
			"args": map[string]any{"Path": filepath.Join(repo, "calc.go")},
		},
	})
	var ptOut, ptErr bytes.Buffer
	if code := runHookPostTool(context.Background(), []string{
		"--format", "antigravity",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
		t.Fatalf("Antigravity PostToolUse failed: code=%d stderr=%s", code, ptErr.String())
	}
	if strings.TrimSpace(ptOut.String()) != "{}" {
		t.Fatalf("Antigravity PostToolUse MUST output exact {}, got %q", ptOut.String())
	}

	// Verify DeliveredToHost is STILL false and DeliveredSnapshotIDs does NOT contain the snapshot!
	stAfterPT, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil || stAfterPT == nil || stAfterPT.LatestReview == nil {
		t.Fatalf("LoadStateArtifactFree after PostToolUse: state=%+v err=%v", stAfterPT, err)
	}
	if stAfterPT.LatestReview.DeliveredToHost || session.HasDeliveredSnapshot(stAfterPT, "revsnap_v1:ag_snap_1") {
		t.Fatalf("Antigravity PostToolUse MUST leave DeliveredToHost=false for PreInvocation delivery: %+v", stAfterPT.LatestReview)
	}
	spawnedMu.Lock()
	if len(spawnedWS) == 0 {
		spawnedMu.Unlock()
		t.Fatalf("expected PostToolUse file edit to trigger detached worker spawn")
	}
	spawnedMu.Unlock()

	// 2. Antigravity PreInvocation (even on invocationNum=2) MUST deliver injectSteps.systemMessage and mark delivered!
	piPayload, _ := json.Marshal(map[string]any{
		"conversationId": "conv-ag-defer",
		"workspacePaths": []string{repo},
		"lastUserInput":  "Continue refactoring",
		"hookEventName":  "PreInvocation",
		"invocationNum":  2,
	})
	var piOut, piErr bytes.Buffer
	if code := runHookPreInvocation(context.Background(), []string{
		"--format", "antigravity",
		"--sessions-dir", sessDir,
	}, bytes.NewReader(piPayload), &piOut, &piErr); code != 0 {
		t.Fatalf("Antigravity PreInvocation failed: code=%d stderr=%s", code, piErr.String())
	}
	var agResp struct {
		InjectSteps []struct {
			SystemMessage *struct {
				SystemMessage string `json:"systemMessage"`
			} `json:"systemMessage"`
		} `json:"injectSteps"`
	}
	if err := json.Unmarshal(piOut.Bytes(), &agResp); err != nil {
		t.Fatalf("parse Antigravity PreInvocation JSON: %v\n%s", err, piOut.String())
	}
	if len(agResp.InjectSteps) != 1 || agResp.InjectSteps[0].SystemMessage == nil ||
		!strings.Contains(agResp.InjectSteps[0].SystemMessage.SystemMessage, "Division by zero panic") {
		t.Fatalf("expected Antigravity injectSteps.systemMessage advisory, got: %s", piOut.String())
	}

	// Verify DeliveredToHost is now true and snapshot is recorded in DeliveredSnapshotIDs.
	stAfterPI, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil || !stAfterPI.LatestReview.DeliveredToHost || !session.HasDeliveredSnapshot(stAfterPI, "revsnap_v1:ag_snap_1") {
		t.Fatalf("expected DeliveredToHost=true and DeliveredSnapshotIDs updated: %+v", stAfterPI)
	}

	// 3. Second Antigravity PreInvocation MUST dedupe and emit exact {}.
	piOut.Reset()
	if code := runHookPreInvocation(context.Background(), []string{
		"--format", "antigravity",
		"--sessions-dir", sessDir,
	}, bytes.NewReader(piPayload), &piOut, &piErr); code != 0 {
		t.Fatalf("second Antigravity PreInvocation failed: code=%d", code)
	}
	if strings.TrimSpace(piOut.String()) != "{}" {
		t.Fatalf("expected deduped {} on second PreInvocation, got %q", piOut.String())
	}
}

func TestPhase10HookStopTimeoutHandoffAndClaudeDeferredPostToolDelivery_F018(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "anthropic")
	t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

	repo := initPhase10CLIGoRepo(t, "feat/claude-stop-timeout")
	_, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	// Make a meaningful edit with a clear division-by-zero bug on line 4.
	writePhase10CLIFile(t, repo, "calc.go", strings.Join([]string{
		"package p10cli",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"",
		"func Multiply(a, b int) int {",
		"\treturn a * b",
		"}",
		"",
		"func Subtract(a, b int) int {",
		"\treturn a - b",
		"}",
	}, "\n")+"\n")

	var (
		reqCount        atomic.Int32
		stopPhaseDone   atomic.Bool
		stopArrivedOnce sync.Once
		stopArrived     = make(chan struct{})
		stopReleaseOnce sync.Once
		stopRelease     = make(chan struct{})
	)
	releaseStopHandler := func() {
		stopReleaseOnce.Do(func() { close(stopRelease) })
	}

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		if !stopPhaseDone.Load() {
			// Signal Stop request arrival and stall until Stop timeout cancels r.Context()
			// or the test releases the handler after runHookStop returns.
			stopArrivedOnce.Do(func() { close(stopArrived) })
			select {
			case <-r.Context().Done():
				return
			case <-stopRelease:
				return
			case <-time.After(5 * time.Second):
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		reviewJSON := `{"summary":"Found division by zero in calc.go.","confirmed_issues":[{"severity":"HIGH","category":"bug","title":"Unchecked division by zero","description":"Divide removes b==0 check","file_path":"calc.go","line":4,"suggested_fix":"Return 0 when b==0"}],"suggested_improvements":[]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-p10-1",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": reviewJSON,
				},
			}},
			"usage": map[string]any{
				"prompt_tokens":     120,
				"completion_tokens": 60,
				"total_tokens":      180,
			},
		})
	}))
	defer slowSrv.Close()
	defer releaseStopHandler()

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	rawCfg := &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:               config.BoolPtr(true),
			DebounceSeconds:       config.IntPtr(0),
			MinChangedLines:       3,
			MaxReviewers:          1,
			MaxBudgetUSDPerReview: 0.15,
			HookWaitSeconds:       config.IntPtr(1),
		},
		Providers: map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               slowSrv.URL + "/v1",
				APIKey:                "test-openai-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		},
		Models: []types.ModelConfig{{
			Alias:    "openai-rev",
			Family:   "openai",
			Engine:   "openai_mock",
			Provider: "openai_mock",
			Model:    "gpt-test",
			Pricing:  &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0, FixedPerCallUSD: 0.01},
		}},
	}
	savePhase10TestRawConfig(t, cfgPath, rawCfg)

	// Preserve stopHookWaitDurationHook across step 6's inline-completion override.
	origWaitFn := stopHookWaitDurationHook
	t.Cleanup(func() { stopHookWaitDurationHook = origWaitFn })

	// Drive the Stop handoff timeout strictly AFTER slowSrv signals Stop arrival
	// (with a separate bounded cleanup fallback so slow -race runners never time out early or hang).
	origTimerFn := stopHookWaitTimerHook
	stopHookWaitTimerHook = func(waitDur time.Duration) (<-chan time.Time, func()) {
		ch := make(chan time.Time, 1)
		cancelWatch := make(chan struct{})
		doneWatch := make(chan struct{})
		var stopOnce sync.Once
		go func() {
			defer close(doneWatch)
			fallback := time.NewTimer(5 * time.Second)
			defer fallback.Stop()
			select {
			case <-stopArrived:
				ch <- time.Now()
			case <-fallback.C:
				ch <- time.Now()
			case <-cancelWatch:
			}
		}()
		return ch, func() {
			stopOnce.Do(func() { close(cancelWatch) })
			<-doneWatch
		}
	}
	t.Cleanup(func() { stopHookWaitTimerHook = origTimerFn })

	// Capture detached worker spawn arguments instead of launching external executable.
	var spawnedMu sync.Mutex
	type spawnCall struct {
		ws, sessDir, cfgPath, token string
	}
	var spawns []spawnCall
	origSpawn := spawnDetachedWorkerHook
	spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
		spawnedMu.Lock()
		spawns = append(spawns, spawnCall{ws: workspacePath, sessDir: sDir, cfgPath: cPath, token: ownerToken})
		spawnedMu.Unlock()
		return nil
	}
	t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

	// 1. Claude Stop hook times out once request reaches slowSrv and hands off to detached worker (empty stdout, exit 0).
	stopPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "Stop",
		"session_id":      "sess-claude-stop",
		"cwd":             repo,
	})
	var stopOut, stopErr bytes.Buffer
	if code := runHookStop(context.Background(), []string{
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--wait-seconds", "1",
	}, bytes.NewReader(stopPayload), &stopOut, &stopErr); code != 0 {
		t.Fatalf("Claude Stop hook failed: code=%d stderr=%s", code, stopErr.String())
	}
	stopPhaseDone.Store(true)
	releaseStopHandler()
	stopHookWaitTimerHook = origTimerFn
	select {
	case <-stopArrived:
	default:
		t.Fatalf("expected Stop hook request to reach slowSrv before handoff timeout")
	}
	if strings.TrimSpace(stopOut.String()) != "" {
		t.Fatalf("timed-out Claude Stop must emit empty stdout, got: %q", stopOut.String())
	}

	spawnedMu.Lock()
	if len(spawns) != 1 {
		spawnedMu.Unlock()
		t.Fatalf("expected exactly 1 detached worker handoff on Stop timeout, got %d", len(spawns))
	}
	handoff := spawns[0]
	spawnedMu.Unlock()

	// Ensure timed-out Stop did NOT pollute LatestReview with provider_unavailable.
	autoStore := session.NewAutoReviewStore(sessDir)
	stBeforeWorker, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree before worker: %v", err)
	}
	if stBeforeWorker.LatestReview != nil {
		t.Fatalf("timed-out Stop must not persist bogus LatestReview, got: %+v", stBeforeWorker.LatestReview)
	}

	// 2. Run the handed-off worker directly -> completes review asynchronously (DeliveredToHost=false).
	var workerOut, workerErr bytes.Buffer
	if code := runHookAutoReviewWorker(context.Background(), []string{
		"--workspace", handoff.ws,
		"--config", handoff.cfgPath,
		"--sessions-dir", handoff.sessDir,
	}, &workerOut, &workerErr); code != 0 {
		t.Fatalf("hook auto-review-worker failed: code=%d stderr=%s", code, workerErr.String())
	}
	stAfterWorker, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil || stAfterWorker.LatestReview == nil || stAfterWorker.LatestReview.Status != "completed" {
		t.Fatalf("expected completed review after worker pass, got state=%+v err=%v", stAfterWorker, err)
	}
	if stAfterWorker.LatestReview.DeliveredToHost || !stAfterWorker.LatestReview.DigestVerified {
		t.Fatalf("expected DigestVerified=true & DeliveredToHost=false before host poll: %+v", stAfterWorker.LatestReview)
	}

	// 3. Subsequent Claude PostToolUse delivers completed advisory via hookSpecificOutput.additionalContext!
	ptPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "sess-claude-stop",
		"cwd":             repo,
		"tool_name":       "Read",
		"tool_input":      map[string]any{"file_path": "calc.go"},
	})
	var ptOut, ptErr bytes.Buffer
	if code := runHookPostTool(context.Background(), []string{
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
		t.Fatalf("Claude PostToolUse failed: code=%d stderr=%s", code, ptErr.String())
	}
	var claudeResp struct {
		HookSpecificOutput struct {
			HookEventName     string `json:"hookEventName"`
			AdditionalContext string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(ptOut.Bytes(), &claudeResp); err != nil {
		t.Fatalf("parse Claude PostToolUse JSON: %v\n%s", err, ptOut.String())
	}
	if claudeResp.HookSpecificOutput.HookEventName != "PostToolUse" ||
		!strings.Contains(claudeResp.HookSpecificOutput.AdditionalContext, "Unchecked division by zero") {
		t.Fatalf("unexpected Claude PostToolUse deferred advisory: %+v", claudeResp)
	}

	// 4. Second Claude PostToolUse MUST dedupe and output empty stdout!
	ptOut.Reset()
	if code := runHookPostTool(context.Background(), []string{
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
		t.Fatalf("second Claude PostToolUse failed: code=%d", code)
	}
	if strings.TrimSpace(ptOut.String()) != "" {
		t.Fatalf("expected empty stdout on second deduped Claude PostToolUse, got %q", ptOut.String())
	}

	// 5. Antigravity Stop with continuationActive=true MUST output {} immediately without calling provider!
	callsBefore := reqCount.Load()
	agStopPayload, _ := json.Marshal(map[string]any{
		"conversationId":     "conv-ag-loop",
		"workspacePaths":     []string{repo},
		"hookEventName":      "Stop",
		"continuationActive": true,
	})
	var agOut, agErr bytes.Buffer
	if code := runHookStop(context.Background(), []string{
		"--format", "antigravity",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--force",
	}, bytes.NewReader(agStopPayload), &agOut, &agErr); code != 0 {
		t.Fatalf("Antigravity continuation Stop failed: code=%d", code)
	}
	if strings.TrimSpace(agOut.String()) != "{}" {
		t.Fatalf("Antigravity continuation Stop MUST emit {}, got %q", agOut.String())
	}
	if reqCount.Load() != callsBefore {
		t.Fatalf("Antigravity continuationActive=true must not invoke provider")
	}

	// 6. Antigravity Stop inline completion (continuationActive=false, --force) with confirmed issues
	// MUST emit strict protojson {"decision":"continue","reason":"..."} via top-level Run(...) dispatch!
	stopHookWaitDurationHook = func(waitSeconds int) time.Duration { return 5 * time.Second }
	agStopInlinePayload, _ := json.Marshal(map[string]any{
		"conversationId":     "conv-ag-inline",
		"workspacePaths":     []string{repo},
		"hookEventName":      "Stop",
		"continuationActive": false,
	})
	agOut.Reset()
	agErr.Reset()
	if code := Run(context.Background(), []string{
		"hook", "stop",
		"--format", "antigravity",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--force",
	}, bytes.NewReader(agStopInlinePayload), &agOut, &agErr); code != 0 {
		t.Fatalf("Antigravity inline Stop failed: code=%d stderr=%s", code, agErr.String())
	}
	var agStopResp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(agOut.Bytes(), &agStopResp); err != nil {
		t.Fatalf("parse Antigravity Stop JSON: %v\n%s", err, agOut.String())
	}
	if agStopResp.Decision != "continue" || !strings.Contains(agStopResp.Reason, "Unchecked division by zero") {
		t.Fatalf("expected Antigravity decision=continue with confirmed issue reason, got: %+v", agStopResp)
	}
}

func TestPhase10HookAutoReviewWorkerSuccessorDrain_F005(t *testing.T) {
	ws1 := initPhase10CLIGoRepo(t, "feat/w1")
	ws2 := initPhase10CLIGoRepo(t, "feat/w2")
	canonWS2, wsHash2, err := config.WorkspaceIdentity(ws2)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(ws2): %v", err)
	}
	writePhase10CLIFile(t, ws1, "calc.go", "package p10cli\n\n// comment only\nfunc Divide(a, b int) int { if b == 0 { return 0 }; return a / b }\n")

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	savePhase10TestRawConfig(t, cfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:                 config.BoolPtr(true),
			MaxConcurrentWorkspaces: 2,
		},
	})

	// Seed pending unattempted work on ws2 so ws1's worker spawns successor for ws2 after releasing claim/slot!
	autoStore := session.NewAutoReviewStore(sessDir)
	if _, err := autoStore.RecordLocalChange(wsHash2, canonWS2, "revsnap_v1:ws2_pending", []string{"calc.go"}, 12, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("RecordLocalChange(ws2): %v", err)
	}

	var spawnedMu sync.Mutex
	var spawnedNext []string
	origSpawn := spawnDetachedWorkerHook
	spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
		spawnedMu.Lock()
		spawnedNext = append(spawnedNext, workspacePath)
		spawnedMu.Unlock()
		return nil
	}
	t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), []string{
		"hook", "auto-review-worker",
		"--workspace", ws1,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("hook auto-review-worker via Run failed: code=%d stderr=%s", code, stderr.String())
	}

	spawnedMu.Lock()
	defer spawnedMu.Unlock()
	if len(spawnedNext) != 1 || spawnedNext[0] != canonWS2 {
		t.Fatalf("expected successor worker spawned for ws2 (%q), got %v", canonWS2, spawnedNext)
	}
}

func TestPhase10ReviewCLI(t *testing.T) {
	repo := initPhase10CLIGoRepo(t, "feat/cli-review")
	sessDir := t.TempDir()
	writePhase10CLIFile(t, repo, "calc.go", strings.Join([]string{
		"package p10cli",
		"",
		"func Divide(a, b int) int {",
		"\tif b == 0 {",
		"\t\treturn 0",
		"\t}",
		"\treturn a / b",
		"}",
		"",
		"func Add(a, b int) int {",
		"\treturn a + b",
		"}",
	}, "\n")+"\n")

	// JSON output with --static-only via top-level Run(...) dispatch (works with zero config file!).
	var jsonOut, jsonErr bytes.Buffer
	code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--sessions-dir", sessDir,
		"--static-only",
		"--json",
	}, strings.NewReader(""), &jsonOut, &jsonErr)
	if code != 0 {
		t.Fatalf("crossverify review --static-only --json failed: code=%d stderr=%s", code, jsonErr.String())
	}
	var rep types.AutoReviewReport
	if err := json.Unmarshal(jsonOut.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal review JSON: %v\n%s", err, jsonOut.String())
	}
	if rep.Status != "static_only" || !rep.DigestVerified || rep.CostUSD != 0 {
		t.Fatalf("unexpected static_only review report: %+v", rep)
	}
	if !strings.HasPrefix(rep.SnapshotID, "revsnap_v1:") || !slices.Contains(rep.ChangedFiles, "calc.go") {
		t.Fatalf("unexpected snapshot/changed files: snapshot=%q files=%v", rep.SnapshotID, rep.ChangedFiles)
	}

	// Human-readable output.
	var textOut, textErr bytes.Buffer
	code = runReview(context.Background(), []string{
		"--workspace", repo,
		"--sessions-dir", sessDir,
		"--static-only",
		"--force",
	}, &textOut, &textErr)
	if code != 0 {
		t.Fatalf("crossverify review text failed: code=%d stderr=%s", code, textErr.String())
	}
	if !strings.Contains(textOut.String(), "CrossVerify Local Review") || !strings.Contains(textOut.String(), "Advisory only") {
		t.Fatalf("unexpected human-readable review output:\n%s", textOut.String())
	}
}

func newPhase10CLITestSandboxWrapper(t *testing.T, markerPath string) []string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		scriptPath := filepath.Join(dir, "cli_pub_wrapper.cmd")
		markerLine := ""
		if strings.TrimSpace(markerPath) != "" {
			markerLine = fmt.Sprintf(">>%q echo wrapped:%%STAGING_DIR%%\r\n", markerPath)
		}
		body := strings.Join([]string{
			"@echo off",
			"setlocal",
			`set "STAGING_DIR=%~1"`,
			`set "STAGING_TMP=%~2"`,
			`if "%STAGING_DIR%"=="" exit /b 11`,
			`if "%STAGING_TMP%"=="" exit /b 12`,
			`if not exist "%STAGING_DIR%\." exit /b 13`,
			`if not exist "%STAGING_TMP%\." exit /b 14`,
			`cd /d "%STAGING_DIR%" || exit /b 15`,
			`set "TMP=%STAGING_TMP%"`,
			`set "TEMP=%STAGING_TMP%"`,
		}, "\r\n") + "\r\n" + markerLine + strings.Join([]string{
			"shift",
			"shift",
			`set "CMD_ARGS="`,
			":collect",
			`if "%~1"=="" goto runcmd`,
			`set "CMD_ARGS=%CMD_ARGS% %1"`,
			"shift",
			"goto collect",
			":runcmd",
			`if "%CMD_ARGS%"=="" exit /b 16`,
			"%CMD_ARGS%",
			"exit /b %ERRORLEVEL%",
		}, "\r\n") + "\r\n"
		if err := os.WriteFile(scriptPath, []byte(body), 0o755); err != nil {
			t.Fatalf("write windows wrapper %s: %v", scriptPath, err)
		}
		return []string{scriptPath, "{staging_dir}", "{staging_tmp}"}
	}

	scriptPath := filepath.Join(dir, "cli_pub_wrapper.sh")
	markerLine := ""
	if strings.TrimSpace(markerPath) != "" {
		quotedMarker := "'" + strings.ReplaceAll(markerPath, "'", `'\''`) + "'"
		markerLine = fmt.Sprintf("printf 'wrapped:%%s\\n' \"$staging_dir\" >> %s\n", quotedMarker)
	}
	body := "#!/bin/sh\n" +
		"set -eu\n" +
		"staging_dir=\"${1:-}\"\n" +
		"staging_tmp=\"${2:-}\"\n" +
		"if [ -z \"$staging_dir\" ] || [ ! -d \"$staging_dir\" ]; then\n" +
		"  echo \"invalid staging_dir: $staging_dir\" >&2\n" +
		"  exit 11\n" +
		"fi\n" +
		"if [ -z \"$staging_tmp\" ] || [ ! -d \"$staging_tmp\" ]; then\n" +
		"  echo \"invalid staging_tmp: $staging_tmp\" >&2\n" +
		"  exit 12\n" +
		"fi\n" +
		"shift 2\n" +
		"if [ \"$#\" -lt 1 ]; then\n" +
		"  echo \"missing command\" >&2\n" +
		"  exit 16\n" +
		"fi\n" +
		"cd \"$staging_dir\"\n" +
		"export TMPDIR=\"$staging_tmp\"\n" +
		markerLine +
		"exec \"$@\"\n"
	if err := os.WriteFile(scriptPath, []byte(body), 0o755); err != nil {
		t.Fatalf("write unix wrapper %s: %v", scriptPath, err)
	}
	return []string{scriptPath, "{staging_dir}", "{staging_tmp}"}
}

func TestPhase10PublishCLI(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10CLIGoRepo(t, "feat/cli-publish")
	bareRemote := t.TempDir()
	runPhase10CLIGit(t, bareRemote, "init", "--bare")
	runPhase10CLIGit(t, repo, "remote", "add", "origin", bareRemote)

	sessDir := t.TempDir()

	// Edit calc.go and calc_test.go so materialized-tree `go test ./...` passes.
	writePhase10CLIFile(t, repo, "calc.go", strings.Join([]string{
		"package p10cli",
		"",
		"func Divide(a, b int) int {",
		"\tif b == 0 {",
		"\t\treturn 0",
		"\t}",
		"\treturn a / b",
		"}",
		"",
		"func Add(a, b int) int { return a + b }",
	}, "\n")+"\n")
	writePhase10CLIFile(t, repo, "calc_test.go", strings.Join([]string{
		"package p10cli",
		"",
		"import \"testing\"",
		"",
		"func TestDivideAndAdd(t *testing.T) {",
		"\tif Divide(10, 2) != 5 || Add(2, 3) != 5 {",
		"\t\tt.Fatal(\"unexpected\")",
		"\t}",
		"}",
	}, "\n")+"\n")

	// 1. Default opt-out config MUST refuse publication fail-closed!
	optOutCfgPath := filepath.Join(t.TempDir(), "optout-config.yaml")
	savePhase10TestRawConfig(t, optOutCfgPath, &config.RawConfig{
		Defaults:  config.DefaultConfig().Defaults,
		GitPolicy: config.DefaultFreshGitPolicy(),
		Autonomy:  config.DefaultAutonomyConfig(),
	})
	var optOutStdout, optOutStderr bytes.Buffer
	if code := runPublish(context.Background(), []string{
		"--workspace", repo,
		"--config", optOutCfgPath,
		"--sessions-dir", sessDir,
	}, &optOutStdout, &optOutStderr); code == 0 {
		t.Fatalf("expected opt-out refusal, got exit 0 stdout=%s", optOutStdout.String())
	}
	if !strings.Contains(optOutStderr.String(), "auto_commit_feature_branches") {
		t.Fatalf("expected opt-out guidance in stderr, got: %s", optOutStderr.String())
	}

	// 1b. Commit-only config: omitting both --commit and --push defaults to commit-only (never silently pushes);
	// explicit --push fails closed when auto_push_feature_branches is false!
	wrapperMarker := filepath.Join(t.TempDir(), "cli-wrapper-marker.txt")
	testWrapper := newPhase10CLITestSandboxWrapper(t, wrapperMarker)

	commitOnlyCfgPath := filepath.Join(t.TempDir(), "commit-only-config.yaml")
	savePhase10TestRawConfig(t, commitOnlyCfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		GitPolicy: config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   false,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		},
		Autonomy: config.AutonomyConfig{
			Mode:                            config.AutonomyModeCollaborative,
			AllowUnconfinedTestSubprocesses: false,
			ExecSandboxWrapper:              testWrapper,
		},
		Projects: map[string]config.ProjectConfig{
			repo: {
				VerifyCommands: map[string]types.VerifyCommand{
					"go_test": {
						Cmd:            []string{"go", "test", "./..."},
						TimeoutSeconds: 60,
						ExecutionSafe:  true,
					},
				},
			},
		},
	})
	var pushDenyOut, pushDenyErr bytes.Buffer
	if code := runPublish(context.Background(), []string{
		"--workspace", repo,
		"--config", commitOnlyCfgPath,
		"--sessions-dir", sessDir,
		"--push",
		"--remote", "origin",
	}, &pushDenyOut, &pushDenyErr); code == 0 {
		t.Fatalf("expected --push refusal when auto_push_feature_branches=false, got exit 0")
	}
	if !strings.Contains(pushDenyErr.String(), "auto_push_feature_branches") {
		t.Fatalf("expected auto_push_feature_branches refusal in stderr, got: %s", pushDenyErr.String())
	}

	// Default (neither --commit nor --push) with --dry-run succeeds as commit-only (never attempts push).
	var defaultDryOut, defaultDryErr bytes.Buffer
	if code := runPublish(context.Background(), []string{
		"--workspace", repo,
		"--config", commitOnlyCfgPath,
		"--sessions-dir", sessDir,
		"--run-checks",
		"--paths", "calc.go,calc_test.go",
		"--dry-run",
		"--json",
	}, &defaultDryOut, &defaultDryErr); code != 0 {
		t.Fatalf("default commit-only --dry-run failed: code=%d stderr=%s", code, defaultDryErr.String())
	}
	var defaultDryRes orchestrator.PublishFeatureBranchResult
	if err := json.Unmarshal(defaultDryOut.Bytes(), &defaultDryRes); err != nil {
		t.Fatalf("unmarshal default dry-run JSON: %v", err)
	}
	if !defaultDryRes.DryRun || defaultDryRes.Pushed || !strings.Contains(defaultDryRes.Message, "commit=true, push=false") {
		t.Fatalf("expected default action to be commit=true, push=false, got %+v", defaultDryRes)
	}

	// 2. Opt-in commit+push config with execution_safe go_test.
	optInCfgPath := filepath.Join(t.TempDir(), "optin-config.yaml")
	savePhase10TestRawConfig(t, optInCfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		GitPolicy: config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		},
		Autonomy: config.AutonomyConfig{
			Mode:                            config.AutonomyModeCollaborative,
			AllowUnconfinedTestSubprocesses: false,
			ExecSandboxWrapper:              testWrapper,
		},
		Projects: map[string]config.ProjectConfig{
			repo: {
				VerifyCommands: map[string]types.VerifyCommand{
					"go_test": {
						Cmd:            []string{"go", "test", "./..."},
						TimeoutSeconds: 60,
						ExecutionSafe:  true,
					},
				},
			},
		},
	})

	headBefore := strings.TrimSpace(runPhase10CLIGit(t, repo, "rev-parse", "HEAD"))

	// Dry-run with --run-checks --json validates materialized tree without moving HEAD.
	var dryOut, dryErr bytes.Buffer
	if code := runPublish(context.Background(), []string{
		"--workspace", repo,
		"--config", optInCfgPath,
		"--sessions-dir", sessDir,
		"--run-checks",
		"--verify-cmd", "go_test",
		"--paths", "calc.go,calc_test.go",
		"--dry-run",
		"--json",
	}, &dryOut, &dryErr); code != 0 {
		t.Fatalf("publish --dry-run failed: code=%d stderr=%s", code, dryErr.String())
	}
	var dryRes orchestrator.PublishFeatureBranchResult
	if err := json.Unmarshal(dryOut.Bytes(), &dryRes); err != nil {
		t.Fatalf("unmarshal dry-run publish JSON: %v\n%s", err, dryOut.String())
	}
	if !dryRes.DryRun || dryRes.Committed || dryRes.Pushed || dryRes.ValidationReceipt == nil || dryRes.ValidationReceipt.ReceiptID == "" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if !dryRes.ValidationReceipt.Confined || dryRes.ValidationReceipt.ConfinementMode != types.PublicationConfinementSandboxWrapper {
		t.Fatalf("expected confined sandbox_wrapper validation receipt, got: %+v", dryRes.ValidationReceipt)
	}
	if markerBytes, merr := os.ReadFile(wrapperMarker); merr != nil || !strings.Contains(string(markerBytes), "wrapped:") {
		t.Fatalf("expected CLI publish validation to execute through sandbox wrapper, got err=%v content=%q", merr, string(markerBytes))
	}
	if headAfterDry := strings.TrimSpace(runPhase10CLIGit(t, repo, "rev-parse", "HEAD")); headAfterDry != headBefore {
		t.Fatalf("dry-run mutated HEAD: got %s, want %s", headAfterDry, headBefore)
	}

	// Real commit + single-ref push via top-level Run(...) dispatch reusing the freshly validated receipt!
	var pubOut, pubErr bytes.Buffer
	if code := Run(context.Background(), []string{
		"publish",
		"--workspace", repo,
		"--config", optInCfgPath,
		"--sessions-dir", sessDir,
		"--commit",
		"--push",
		"--remote", "origin",
		"--message", "feat(p10): add Add helper",
		"--paths", "calc.go,calc_test.go",
	}, strings.NewReader(""), &pubOut, &pubErr); code != 0 {
		t.Fatalf("publish --commit --push failed: code=%d stderr=%s", code, pubErr.String())
	}
	outStr := pubOut.String()
	for _, wantSubstr := range []string{
		"CrossVerify Feature-Branch Publication",
		"refs/heads/feat/cli-publish",
		"committed=true | pushed=true",
		"Live Index Reconciled",
		"git reset --soft HEAD~1",
		"git revert ",
	} {
		if !strings.Contains(outStr, wantSubstr) {
			t.Fatalf("expected %q in publish output, got:\n%s", wantSubstr, outStr)
		}
	}

	headAfterPub := strings.TrimSpace(runPhase10CLIGit(t, repo, "rev-parse", "HEAD"))
	if headAfterPub == headBefore {
		t.Fatalf("expected HEAD to advance after publish commit")
	}
	remoteHead := strings.TrimSpace(runPhase10CLIGit(t, bareRemote, "rev-parse", "refs/heads/feat/cli-publish"))
	if remoteHead != headAfterPub {
		t.Fatalf("remote ref mismatch: remote=%s local=%s", remoteHead, headAfterPub)
	}
}

func TestPhase10PublishCLISandboxConfinementAndPostRefFailure_Batch3_F002_F003(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10CLIGoRepo(t, "feat/cli-batch3")
	missingRemote := filepath.Join(t.TempDir(), "missing-bare.git")
	runPhase10CLIGit(t, repo, "remote", "add", "origin", missingRemote)
	sessDir := t.TempDir()

	writePhase10CLIFile(t, repo, "calc.go", "package p10cli\n\n// batch3 edit\nfunc Divide(a, b int) int {\n\tif b == 0 {\n\t\treturn 0\n\t}\n\treturn a / b\n}\n")

	// 1. F-002: Missing exec_sandbox_wrapper MUST fail closed even with allow_unconfined_test_subprocesses=true!
	noWrapperCfgPath := filepath.Join(t.TempDir(), "nowrapper.yaml")
	savePhase10TestRawConfig(t, noWrapperCfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		GitPolicy: config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		},
		Autonomy: config.AutonomyConfig{
			Mode:                            config.AutonomyModeCollaborative,
			AllowUnconfinedTestSubprocesses: true,
		},
		Projects: map[string]config.ProjectConfig{
			repo: {
				VerifyCommands: map[string]types.VerifyCommand{
					"go_test": {
						Cmd:            []string{"go", "test", "./..."},
						TimeoutSeconds: 60,
						ExecutionSafe:  true,
					},
				},
			},
		},
	})
	var nwOut, nwErr bytes.Buffer
	if code := runPublish(context.Background(), []string{
		"--workspace", repo,
		"--config", noWrapperCfgPath,
		"--sessions-dir", sessDir,
		"--commit",
		"--run-checks",
		"--paths", "calc.go",
	}, &nwOut, &nwErr); code == 0 || !strings.Contains(nwErr.String(), "exec_sandbox_wrapper") {
		t.Fatalf("F-002: expected exec_sandbox_wrapper required refusal, got code=%d stderr=%q", code, nwErr.String())
	}

	// 2. F-003: With wrapper configured, commit succeeds and push fails -> CLI exits 1 BUT surfaces
	//    the already-committed Commit SHA + recovery commands on stdout and error on stderr!
	markerPath := filepath.Join(t.TempDir(), "cli-batch3-marker.txt")
	wrappedCfgPath := filepath.Join(t.TempDir(), "wrapped.yaml")
	savePhase10TestRawConfig(t, wrappedCfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		GitPolicy: config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		},
		Autonomy: config.AutonomyConfig{
			Mode:                            config.AutonomyModeCollaborative,
			AllowUnconfinedTestSubprocesses: false,
			ExecSandboxWrapper:              newPhase10CLITestSandboxWrapper(t, markerPath),
		},
		Projects: map[string]config.ProjectConfig{
			repo: {
				VerifyCommands: map[string]types.VerifyCommand{
					"go_test": {
						Cmd:            []string{"go", "test", "./..."},
						TimeoutSeconds: 60,
						ExecutionSafe:  true,
					},
				},
			},
		},
	})

	headBefore := strings.TrimSpace(runPhase10CLIGit(t, repo, "rev-parse", "HEAD"))
	var pfOut, pfErr bytes.Buffer
	code := Run(context.Background(), []string{
		"publish",
		"--workspace", repo,
		"--config", wrappedCfgPath,
		"--sessions-dir", sessDir,
		"--commit",
		"--push",
		"--run-checks",
		"--remote", "origin",
		"--message", "feat(batch3): commit before push failure",
		"--paths", "calc.go",
	}, strings.NewReader(""), &pfOut, &pfErr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when push fails after commit")
	}
	headAfter := strings.TrimSpace(runPhase10CLIGit(t, repo, "rev-parse", "HEAD"))
	if headAfter == headBefore {
		t.Fatalf("expected HEAD to have moved on commit before push failure")
	}
	if !strings.Contains(pfOut.String(), headAfter) ||
		!strings.Contains(pfOut.String(), "committed=true | pushed=false") ||
		!strings.Contains(pfOut.String(), "git reset --soft HEAD~1") {
		t.Fatalf("expected CLI stdout to surface committed SHA %s and recovery commands, got:\n%s", headAfter, pfOut.String())
	}
	if !strings.Contains(pfErr.String(), headAfter) {
		t.Fatalf("expected CLI stderr to surface committed SHA %s, got:\n%s", headAfter, pfErr.String())
	}
	if markerBytes, merr := os.ReadFile(markerPath); merr != nil || !strings.Contains(string(markerBytes), "wrapped:") {
		t.Fatalf("expected wrapper marker to be written, got err=%v content=%q", merr, string(markerBytes))
	}
}
