package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

var blockedE2EEnvVars = map[string]bool{
	"CROSSVERIFY_SKIP_HOOK":            true,
	"CROSSVERIFY_HOOK_MODE":            true,
	"CROSSVERIFY_STRICT_COMMIT_GATE":   true,
	"CROSSVERIFY_HOOK_MAX_AGE_MINUTES": true,
	"CROSSVERIFY_SESSIONS_DIR":         true,
	"CROSSVERIFY_CONFIG":               true,
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
	"GIT_INDEX_FILE":                   true,
	"GIT_COMMON_DIR":                   true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_PREFIX":                       true,
	"GIT_QUARANTINE_PATH":              true,
	"GIT_CONFIG":                       true,
	"GIT_CONFIG_PARAMETERS":            true,
	"GIT_CONFIG_COUNT":                 true,
	"GIT_CONFIG_GLOBAL":                true,
	"GIT_CONFIG_SYSTEM":                true,
	"GIT_CONFIG_NOSYSTEM":              true,
}

func buildCrossverifyBinary(t *testing.T) string {
	t.Helper()
	exeName := "crossverify"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), exeName)
	cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/crossverify")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/crossverify failed: %v\n%s", err, string(out))
	}
	return binPath
}

func sanitizedGitEnv(sessDir string, extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(kv[:eq])
		if blockedE2EEnvVars[key] || strings.HasPrefix(key, "GIT_CONFIG_KEY_") || strings.HasPrefix(key, "GIT_CONFIG_VALUE_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"CROSSVERIFY_SESSIONS_DIR="+sessDir,
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
	)
	return append(env, extra...)
}

func runGitCmd(dir, sessDir string, extraEnv []string, args ...string) (string, error) {
	fullArgs := args
	if dir != "" {
		fullArgs = append([]string{"-C", dir}, args...)
	}
	cmd := exec.Command("git", fullArgs...)
	cmd.Env = sanitizedGitEnv(sessDir, extraEnv...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustGit(t *testing.T, dir, sessDir string, extraEnv []string, args ...string) string {
	t.Helper()
	out, err := runGitCmd(dir, sessDir, extraEnv, args...)
	if err != nil {
		t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, err, out)
	}
	return out
}

func installGitHooks(t *testing.T, hooksDir, binPath string) {
	t.Helper()
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("mkdir hooks dir %s: %v", hooksDir, err)
	}
	slashBin := filepath.ToSlash(binPath)
	hooks := map[string]string{
		"pre-commit": "#!/bin/sh\n\"" + slashBin + "\" hook git-pre-commit\n",
		"pre-push":   "#!/bin/sh\n\"" + slashBin + "\" hook git-pre-push\n",
	}
	for name, script := range hooks {
		p := filepath.Join(hooksDir, name)
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatalf("write hook %s: %v", p, err)
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatalf("chmod hook %s: %v", p, err)
		}
	}
}

func runCodeDeliveryPreCommitAudit(t *testing.T, sessDir, workspacePath, objective, expectedSnippet string) {
	t.Helper()
	var sawToolMsg atomic.Bool
	var sawExpectedSnippet atomic.Bool

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{
					map[string]any{"id": "claude/claude-opus-4-6"},
				},
			})
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		var reqPayload struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(rawBody, &reqPayload)

		hasToolResponse := false
		for _, m := range reqPayload.Messages {
			if m.Role == "tool" {
				hasToolResponse = true
				sawToolMsg.Store(true)
				if s, ok := m.Content.(string); ok && strings.Contains(s, expectedSnippet) {
					sawExpectedSnippet.Store(true)
				}
			}
		}
		if !hasToolResponse {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "call_read_app",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":"app.go"}`,
							},
						}},
					},
				}},
			})
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"reviewed app.go changes","derived_invariants":[{"id":"INV-1","description":"staged code passes tests","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify staged app.go changes","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
	}
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("session.NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := orchestrator.New(cfg, store, reg, pb)

	wait := 30
	resp, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
		WorkspacePath: workspacePath,
		Objective:     objective,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0, Output: "ok"},
		},
		WaitSeconds: &wait,
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit failed: %v", err)
	}
	if resp.Status != types.JobCompleted || resp.Verdict != types.VerdictPass {
		t.Fatalf("expected completed PASS from StartAudit, got status=%s verdict=%s resp=%+v", resp.Status, resp.Verdict, resp)
	}
	if !sawToolMsg.Load() || !sawExpectedSnippet.Load() {
		t.Fatalf("mock Magpie did not observe expected read_file tool output containing %q (sawTool=%v sawSnippet=%v)",
			expectedSnippet, sawToolMsg.Load(), sawExpectedSnippet.Load())
	}
}

func TestE2EInstalledPreCommitAndPrePushAgainstBareRemote(t *testing.T) {
	binPath := buildCrossverifyBinary(t)
	root := t.TempDir()
	bareDir := filepath.Join(root, "remote.git")
	repoDir := filepath.Join(root, "repo")
	sessDir := t.TempDir()

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	for _, dir := range []string{bareDir, repoDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	mustGit(t, bareDir, sessDir, nil, "init", "--bare")
	mustGit(t, repoDir, sessDir, nil, "init", "-b", "main")
	mustGit(t, repoDir, sessDir, nil, "config", "user.name", "E2E Tester")
	mustGit(t, repoDir, sessDir, nil, "config", "user.email", "e2e@example.com")
	mustGit(t, repoDir, sessDir, nil, "remote", "add", "origin", bareDir)

	appPath := filepath.Join(repoDir, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c1: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "initial c1")
	c1 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")

	installGitHooks(t, filepath.Join(repoDir, ".git", "hooks"), binPath)

	// Step A: Unreviewed push on c1 MUST be denied and leave bare remote without refs/heads/main.
	if out, err := runGitCmd(repoDir, sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step A: expected CrossVerify denial on unreviewed push, err=%v out=%q", err, out)
	}
	if out, err := runGitCmd("", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", "refs/heads/main"); err == nil {
		t.Fatalf("Step A: bare remote MUST NOT have refs/heads/main, got %q", out)
	}

	// Step B: Stage edit, run live StartAudit -> PASS, then commit & push succeed and advance bare remote to c2.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c2_reviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c2: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	runCodeDeliveryPreCommitAudit(t, sessDir, repoDir, "Verify reviewed c2 change", "c2_reviewed")

	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "reviewed c2")
	c2 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")
	if c2 == c1 {
		t.Fatalf("Step B: expected new commit c2 != c1 (%s)", c1)
	}
	mustGit(t, repoDir, sessDir, nil, "push", "origin", "main")
	remoteMain := mustGit(t, "", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", "refs/heads/main")
	if remoteMain != c2 {
		t.Fatalf("Step B: bare remote refs/heads/main = %s, want %s", remoteMain, c2)
	}

	// Step C: Post-PASS unreviewed staged edit MUST be denied on commit and keep HEAD at c2.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c3_unreviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c3: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	if out, err := runGitCmd(repoDir, sessDir, nil, "commit", "-m", "unreviewed c3"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step C: expected CrossVerify denial on post-PASS unreviewed commit, err=%v out=%q", err, out)
	}
	if head := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD"); head != c2 {
		t.Fatalf("Step C: expected HEAD to remain at c2 (%s), got %s", c2, head)
	}

	// Step D: Commit with CROSSVERIFY_SKIP_HOOK=1 creates c3, then push WITHOUT skip hatch MUST be denied and remote stays at c2.
	mustGit(t, repoDir, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "commit", "-m", "unreviewed c3")
	c3 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")
	if c3 == c2 {
		t.Fatalf("Step D: expected distinct c3 != c2 (%s)", c2)
	}
	if out, err := runGitCmd(repoDir, sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step D: expected CrossVerify denial on push of unreviewed c3, err=%v out=%q", err, out)
	}
	remoteAfter := mustGit(t, "", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", "refs/heads/main")
	if remoteAfter != c2 {
		t.Fatalf("Step D: bare remote refs/heads/main = %s, want unchanged c2 (%s)", remoteAfter, c2)
	}
}

func TestE2ELinkedGitWorktreeRealHookInvocation(t *testing.T) {
	binPath := buildCrossverifyBinary(t)
	root := t.TempDir()
	bareDir := filepath.Join(root, "remote.git")
	mainRepo := filepath.Join(root, "main-repo")
	wtPath := filepath.Join(root, "wt-main")
	sessDir := t.TempDir()

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	for _, dir := range []string{bareDir, mainRepo} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	mustGit(t, bareDir, sessDir, nil, "init", "--bare")
	mustGit(t, mainRepo, sessDir, nil, "init", "-b", "base")
	mustGit(t, mainRepo, sessDir, nil, "config", "user.name", "E2E Tester")
	mustGit(t, mainRepo, sessDir, nil, "config", "user.email", "e2e@example.com")
	mustGit(t, mainRepo, sessDir, nil, "remote", "add", "origin", bareDir)

	if err := os.WriteFile(filepath.Join(mainRepo, "app.go"), []byte("package app\nfunc Hello() string { return \"c0\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c0: %v", err)
	}
	mustGit(t, mainRepo, sessDir, nil, "add", "app.go")
	mustGit(t, mainRepo, sessDir, nil, "commit", "-m", "initial c0")

	mustGit(t, mainRepo, sessDir, nil, "worktree", "add", wtPath, "-b", "main")
	installGitHooks(t, filepath.Join(mainRepo, ".git", "hooks"), binPath)

	wtApp := filepath.Join(wtPath, "app.go")
	c0 := mustGit(t, wtPath, sessDir, nil, "rev-parse", "HEAD")

	// Step A: Unreviewed commit in linked worktree MUST be denied and leave HEAD at c0.
	if err := os.WriteFile(wtApp, []byte("package app\nfunc Hello() string { return \"wt_c1_unreviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write wt app.go c1: %v", err)
	}
	mustGit(t, wtPath, sessDir, nil, "add", "app.go")
	if out, err := runGitCmd(wtPath, sessDir, nil, "commit", "-m", "wt unreviewed"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step A: expected CrossVerify denial on unreviewed worktree commit, err=%v out=%q", err, out)
	}
	if head := mustGit(t, wtPath, sessDir, nil, "rev-parse", "HEAD"); head != c0 {
		t.Fatalf("Step A: expected worktree HEAD to remain at c0 (%s), got %s", c0, head)
	}

	// Step B: Skip-hatched commit in linked worktree -> push without skip hatch MUST be denied.
	mustGit(t, wtPath, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "commit", "-m", "wt skip c1")
	c1 := mustGit(t, wtPath, sessDir, nil, "rev-parse", "HEAD")
	if c1 == c0 {
		t.Fatalf("Step B: expected distinct worktree commit c1 != c0 (%s)", c0)
	}
	if out, err := runGitCmd(wtPath, sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step B: expected CrossVerify denial on unreviewed worktree push, err=%v out=%q", err, out)
	}
	if out, err := runGitCmd("", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", "refs/heads/main"); err == nil {
		t.Fatalf("Step B: bare remote MUST NOT have refs/heads/main, got %q", out)
	}

	// Step C: Reviewed worktree commit + push succeeds and updates bare remote.
	if err := os.WriteFile(wtApp, []byte("package app\nfunc Hello() string { return \"wt_c2_reviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write wt app.go c2: %v", err)
	}
	mustGit(t, wtPath, sessDir, nil, "add", "app.go")
	runCodeDeliveryPreCommitAudit(t, sessDir, wtPath, "Verify linked worktree reviewed commit", "wt_c2_reviewed")

	mustGit(t, wtPath, sessDir, nil, "commit", "-m", "wt reviewed")
	wtHead := mustGit(t, wtPath, sessDir, nil, "rev-parse", "HEAD")
	mustGit(t, wtPath, sessDir, nil, "push", "origin", "main")
	remoteMain := mustGit(t, "", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", "refs/heads/main")
	if remoteMain != wtHead {
		t.Fatalf("Step C: bare remote refs/heads/main = %s, want worktree HEAD %s", remoteMain, wtHead)
	}

	// Step D: Subsequent unreviewed commit in linked worktree MUST be denied and leave HEAD at wtHead.
	if err := os.WriteFile(wtApp, []byte("package app\nfunc Hello() string { return \"wt_c3_unreviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write wt app.go c3: %v", err)
	}
	mustGit(t, wtPath, sessDir, nil, "add", "app.go")
	if out, err := runGitCmd(wtPath, sessDir, nil, "commit", "-m", "wt unreviewed 2"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step D: expected CrossVerify denial on follow-up unreviewed worktree commit, err=%v out=%q", err, out)
	}
	if head := mustGit(t, wtPath, sessDir, nil, "rev-parse", "HEAD"); head != wtHead {
		t.Fatalf("Step D: expected worktree HEAD to remain at wtHead (%s), got %s", wtHead, head)
	}
}
