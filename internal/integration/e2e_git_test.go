package integration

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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/hook"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

var blockedE2EEnvVars = map[string]bool{
	"CROSSVERIFY_SKIP_HOOK":            true,
	"CROSSVERIFY_OVERRIDE_TOKEN":       true,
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

var (
	cachedCrossverifyBinOnce sync.Once
	cachedCrossverifyBinDir  string
	cachedCrossverifyBinPath string
	cachedCrossverifyBinErr  error
)

func buildCrossverifyBinary(t *testing.T) string {
	t.Helper()
	cachedCrossverifyBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "crossverify-int-bin-*")
		if err != nil {
			cachedCrossverifyBinErr = fmt.Errorf("mkdirtemp crossverify binary dir: %w", err)
			return
		}
		cachedCrossverifyBinDir = dir
		exeName := "crossverify"
		if runtime.GOOS == "windows" {
			exeName += ".exe"
		}
		binPath := filepath.Join(dir, exeName)
		cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/crossverify")
		if out, err := cmd.CombinedOutput(); err != nil {
			cachedCrossverifyBinErr = fmt.Errorf("go build cmd/crossverify failed: %w\n%s", err, string(out))
			return
		}
		cachedCrossverifyBinPath = binPath
	})
	if cachedCrossverifyBinErr != nil {
		t.Fatalf("%v", cachedCrossverifyBinErr)
	}
	return cachedCrossverifyBinPath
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
	resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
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

	// Step D: CROSSVERIFY_SKIP_HOOK=1 MUST FAIL to bypass pre-commit AND pre-push hooks!
	// Use git commit --no-verify to create unreviewed c3 locally, then verify pre-push denies both with and without CROSSVERIFY_SKIP_HOOK=1.
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "commit", "-m", "skip must fail"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step D: CROSSVERIFY_SKIP_HOOK=1 must fail pre-commit hook, err=%v out=%q", err, out)
	}
	if head := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD"); head != c2 {
		t.Fatalf("Step D: expected HEAD to remain at c2 (%s) after denied CROSSVERIFY_SKIP_HOOK=1 commit, got %s", c2, head)
	}
	mustGit(t, repoDir, sessDir, nil, "commit", "--no-verify", "-m", "unreviewed c3")
	c3 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")
	if c3 == c2 {
		t.Fatalf("Step D: expected distinct c3 != c2 (%s)", c2)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step D: CROSSVERIFY_SKIP_HOOK=1 must fail pre-push hook, err=%v out=%q", err, out)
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

	// Step B: CROSSVERIFY_SKIP_HOOK=1 MUST FAIL to bypass pre-commit/pre-push in linked worktree;
	// use git commit --no-verify to create unreviewed c1, then push MUST be denied (with and without CROSSVERIFY_SKIP_HOOK=1).
	if out, err := runGitCmd(wtPath, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "commit", "-m", "wt skip must fail"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step B: CROSSVERIFY_SKIP_HOOK=1 must fail worktree pre-commit hook, err=%v out=%q", err, out)
	}
	mustGit(t, wtPath, sessDir, nil, "commit", "--no-verify", "-m", "wt unreviewed c1")
	c1 := mustGit(t, wtPath, sessDir, nil, "rev-parse", "HEAD")
	if c1 == c0 {
		t.Fatalf("Step B: expected distinct worktree commit c1 != c0 (%s)", c0)
	}
	if out, err := runGitCmd(wtPath, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Step B: CROSSVERIFY_SKIP_HOOK=1 must fail worktree pre-push hook, err=%v out=%q", err, out)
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

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func installHelperGitHooks(t *testing.T, hooksDir, testBin, authPath string) {
	t.Helper()
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("mkdir hooks dir %s: %v", hooksDir, err)
	}
	slashBin := filepath.ToSlash(testBin)
	slashAuth := filepath.ToSlash(authPath)
	for _, mode := range []string{"pre-commit", "pre-push"} {
		script := fmt.Sprintf("#!/bin/sh\nexport CROSSVERIFY_HOOK_MODE=\"${CROSSVERIFY_HOOK_MODE:-legacy}\"\nexport CROSSVERIFY_TEST_HELPER_HOOK=%s\nexport CROSSVERIFY_TEST_HELPER_AUTH=%s\nexec %s '-test.run=^TestHelperInstalledGitHook$'\n",
			posixSingleQuote(mode),
			posixSingleQuote(slashAuth),
			posixSingleQuote(slashBin),
		)
		p := filepath.Join(hooksDir, mode)
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatalf("write helper hook %s: %v", p, err)
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatalf("chmod helper hook %s: %v", p, err)
		}
	}
}

// TestHelperInstalledGitHook acts as a TestHelperProcess entry point invoked by
// real .git/hooks/pre-commit and .git/hooks/pre-push scripts in E2E override tests
// so isolated override_auth.json fixtures can be exercised without mutating the
// real OS user's override_auth.json or adding any production env backdoor.
func TestHelperInstalledGitHook(t *testing.T) {
	mode := os.Getenv("CROSSVERIFY_TEST_HELPER_HOOK")
	if mode == "" {
		return
	}
	sessDir := os.Getenv("CROSSVERIFY_SESSIONS_DIR")
	authPath := os.Getenv("CROSSVERIFY_TEST_HELPER_AUTH")
	if strings.TrimSpace(authPath) == "" {
		fmt.Fprintln(os.Stderr, "CROSSVERIFY_TEST_HELPER_AUTH must be set in test helper hook mode")
		os.Exit(2)
	}
	switch mode {
	case "pre-commit":
		os.Exit(hook.RunGitPreCommitWithOverrideAuth("", os.Stdout, os.Stderr, sessDir, authPath))
	case "pre-push":
		os.Exit(hook.RunGitPrePushWithOverrideAuth("", os.Stdin, os.Stdout, os.Stderr, sessDir, authPath))
	default:
		fmt.Fprintf(os.Stderr, "unknown helper hook mode: %s\n", mode)
		os.Exit(2)
	}
}

func assertBareRemoteRefMissing(t *testing.T, bareDir, sessDir, ref string) {
	t.Helper()
	if out, err := runGitCmd("", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", ref); err == nil {
		t.Fatalf("bare remote MUST NOT have %s, got %q", ref, out)
	}
}

func assertBareRemoteRefEquals(t *testing.T, bareDir, sessDir, ref, want string) {
	t.Helper()
	got := mustGit(t, "", sessDir, nil, "--git-dir", bareDir, "rev-parse", "--verify", ref)
	if got != want {
		t.Fatalf("bare remote %s = %s, want %s", ref, got, want)
	}
}

func TestE2EHumanOverrideCommitPushAndAnnotatedTagParity(t *testing.T) {
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	root := t.TempDir()
	bareDir := filepath.Join(root, "remote.git")
	repoDir := filepath.Join(root, "repo")
	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	t.Setenv("CROSSVERIFY_SKIP_HOOK", "")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")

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
	if err := os.WriteFile(appPath, []byte("package app\nfunc Base() string { return \"c0\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c0: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "initial c0")
	c0SHA := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")

	now := time.Now().UTC()
	if err := session.InitHumanOverrideAuth(authPath, "e2e-override-passphrase", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	normRepo, err := config.NormalizeWorkspacePath(repoDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath repo: %v", err)
	}
	normGitDir, err := config.NormalizeWorkspacePath(filepath.Join(repoDir, ".git"))
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath gitdir: %v", err)
	}
	auth := hook.NewAuthorizerWithOverrideAuth(sessDir, authPath)

	// Install real executable .git/hooks/pre-commit and .git/hooks/pre-push invoking
	// TestHelperInstalledGitHook with isolated authPath.
	installHelperGitHooks(t, filepath.Join(repoDir, ".git", "hooks"), testBin, authPath)

	runPreTool := func(cmdLine string) (string, string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repoDir,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := hook.RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, sessDir, authPath); code != 0 {
			t.Fatalf("RunPreToolWithOverrideAuth(%q) exit %d: out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
		var resp map[string]string
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal PreToolUse output %q: %v", out.String(), err)
		}
		return resp["decision"], resp["reason"]
	}

	// Stage c1_override change on main for Case 0 and Case 1.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Base() string { return \"c1_override\" }\n"), 0o600); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")

	// Case 0: CROSSVERIFY_SKIP_HOOK=1 MUST be rejected by PreToolUse AND real installed
	// .git/hooks/pre-commit & .git/hooks/pre-push, leaving HEAD and bare remote unchanged.
	if dec, _ := runPreTool(`CROSSVERIFY_SKIP_HOOK=1 git commit -m "skip must fail"`); dec != "deny" {
		t.Fatalf("Case 0: CROSSVERIFY_SKIP_HOOK=1 PreToolUse commit expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "commit", "-m", "skip must fail"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 0: real git commit with CROSSVERIFY_SKIP_HOOK=1 expected CrossVerify denial, err=%v out=%q", err, out)
	}
	if head := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD"); head != c0SHA {
		t.Fatalf("Case 0: expected HEAD to remain at c0 (%s), got %s", c0SHA, head)
	}
	if dec, _ := runPreTool(`CROSSVERIFY_SKIP_HOOK=1 git push origin main`); dec != "deny" {
		t.Fatalf("Case 0: CROSSVERIFY_SKIP_HOOK=1 PreToolUse push expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_SKIP_HOOK=1"}, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 0: real git push with CROSSVERIFY_SKIP_HOOK=1 expected CrossVerify denial, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/heads/main")

	// Case 1: Commit override — denies after working-tree tamper, allows exact snapshot via
	// real `git commit`, and denies `git push origin main` (DenialOverrideActionMismatch).
	sb, err := sandbox.New(repoDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gcCommit := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	commitTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "commit",
		Reason:              "e2e commit override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		CommitBinding:       session.BuildPassBinding(&gcCommit, gate.CurrentPolicyVersion, "", now),
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride commit: %v", err)
	}

	// Post-override tamper invalidates commit override on BOTH PreToolUse and real git commit.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Base() string { return \"c1_tampered\" }\n"), 0o600); err != nil {
		t.Fatalf("write c1 tampered: %v", err)
	}
	if dec, _ := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "c1"`, commitTok)); dec != "deny" {
		t.Fatalf("Case 1: tampered working tree PreToolUse expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + commitTok}, "commit", "-m", "c1"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 1: tampered working tree real git commit expected CrossVerify denial, err=%v out=%q", err, out)
	}
	if head := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD"); head != c0SHA {
		t.Fatalf("Case 1: expected HEAD to remain at c0 (%s) after tampered commit, got %s", c0SHA, head)
	}

	// Restore exact authorized snapshot -> PreToolUse allows AND real `git commit` succeeds
	// through the installed .git/hooks/pre-commit hook (no --no-verify).
	if err := os.WriteFile(appPath, []byte("package app\nfunc Base() string { return \"c1_override\" }\n"), 0o600); err != nil {
		t.Fatalf("restore c1: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	if dec, reason := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "c1"`, commitTok)); dec != "allow" {
		t.Fatalf("Case 1: exact snapshot PreToolUse commit expected allow, got %s (%s)", dec, reason)
	}
	mustGit(t, repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + commitTok}, "commit", "-m", "c1")
	c1SHA := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")
	if c1SHA == c0SHA {
		t.Fatalf("Case 1: expected HEAD to advance beyond c0 (%s)", c0SHA)
	}

	// Using the commit override token for push MUST be denied (DenialOverrideActionMismatch)
	// on Authorizer, PreToolUse, AND real `git push origin main`.
	if dec := auth.AuthorizeDelivery(hook.DeliveryRequest{
		Action:        hook.DeliveryPush,
		WorkDir:       repoDir,
		TargetRefs:    []string{"HEAD"},
		OverrideToken: commitTok,
		Now:           now,
	}); dec.Allowed || dec.Code != hook.DenialOverrideActionMismatch {
		t.Fatalf("Case 1: commit override used for push expected DenialOverrideActionMismatch, got %+v", dec)
	}
	if dec, _ := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, commitTok)); dec != "deny" {
		t.Fatalf("Case 1: commit override used for PreToolUse push expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + commitTok}, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 1: real git push with commit override expected CrossVerify denial, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/heads/main")

	// Case 2: Push override bound to refs/heads/feat — denies same-commit different-ref `other`
	// and multi-ref `feat other`, allows real `git push origin feat`.
	mustGit(t, repoDir, sessDir, nil, "checkout", "-b", "feat")
	mustGit(t, repoDir, sessDir, nil, "branch", "other", "feat")
	featCommit1 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "refs/heads/feat")
	featTree1 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "refs/heads/feat^{tree}")
	if featCommit1 != c1SHA {
		t.Fatalf("Case 2: expected featCommit1 (%s) == c1SHA (%s)", featCommit1, c1SHA)
	}

	pushTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "push",
		Reason:              "e2e push feat override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featCommit1, TreeSHA: featTree1}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride push feat: %v", err)
	}

	// Same commit on unauthorized ref `other` MUST deny on BOTH PreToolUse and real git push.
	if dec, _ := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin other`, pushTok)); dec != "deny" {
		t.Fatalf("Case 2: same-commit unauthorized ref other PreToolUse expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + pushTok}, "push", "origin", "other"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 2: real git push origin other expected CrossVerify denial, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/heads/other")

	// Multi-ref push containing authorized `feat` + unauthorized `other` MUST deny on BOTH.
	if dec, _ := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat other`, pushTok)); dec != "deny" {
		t.Fatalf("Case 2: multi-ref push with unauthorized other PreToolUse expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + pushTok}, "push", "origin", "feat", "other"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 2: real multi-ref git push feat other expected CrossVerify denial, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/heads/feat")
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/heads/other")

	// Authorized ref `feat` MUST allow on PreToolUse AND succeed via real `git push origin feat`.
	if dec, reason := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat`, pushTok)); dec != "allow" {
		t.Fatalf("Case 2: push override for feat PreToolUse expected allow, got %s (%s)", dec, reason)
	}
	mustGit(t, repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + pushTok}, "push", "origin", "feat")
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/feat", featCommit1)

	// Case 3: Annotated tag `v1.0` whose real pre-push `<local_sha>` is a tag object OID
	// (NOT the commit OID): Authorizer peels `<oid>^{commit}`/`<oid>^{tree}` cleanly while
	// still denying same-commit unauthorized annotated tag `v2.0`.
	mustGit(t, repoDir, sessDir, nil, "tag", "-a", "v1.0", "-m", "release v1.0", "feat")
	mustGit(t, repoDir, sessDir, nil, "tag", "-a", "v2.0", "-m", "same commit different tag", "feat")
	tagObjSHA := mustGit(t, repoDir, sessDir, nil, "rev-parse", "refs/tags/v1.0")
	if tagObjSHA == featCommit1 {
		t.Fatalf("Case 3: expected annotated tag object OID != commit SHA (%s)", featCommit1)
	}

	tagTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "push",
		Reason:              "e2e annotated tag v1.0 override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/tags/v1.0", RemoteRef: "refs/tags/v1.0", CommitSHA: featCommit1, TreeSHA: featTree1}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride tag v1.0: %v", err)
	}

	// Same commit via unauthorized annotated tag v2.0 MUST deny on BOTH PreToolUse and real git push.
	if dec, _ := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin v2.0`, tagTok)); dec != "deny" {
		t.Fatalf("Case 3: unauthorized tag v2.0 PreToolUse expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + tagTok}, "push", "origin", "v2.0"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 3: real git push origin v2.0 expected CrossVerify denial, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/tags/v2.0")

	// Authorized annotated tag v1.0 MUST allow on PreToolUse AND succeed via real `git push origin v1.0`.
	if dec, reason := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin v1.0`, tagTok)); dec != "allow" {
		t.Fatalf("Case 3: annotated tag v1.0 PreToolUse expected allow, got %s (%s)", dec, reason)
	}
	mustGit(t, repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + tagTok}, "push", "origin", "v1.0")
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/tags/v1.0", tagObjSHA)

	// Case 4: Post-override new commit on `feat` invalidates stale `pushTok` (bound to featCommit1)
	// on BOTH PreToolUse AND real `git push origin feat`, keeping bare remote at featCommit1.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Base() string { return \"c2_feat\" }\n"), 0o600); err != nil {
		t.Fatalf("write c2_feat: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	// On non-protected branch `feat` in non-strict mode, real `git commit` passes installed pre-commit cleanly.
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "c2 feat")
	featCommit2 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "refs/heads/feat")
	if featCommit2 == featCommit1 {
		t.Fatalf("Case 4: expected featCommit2 != featCommit1 (%s)", featCommit1)
	}

	if dec, _ := runPreTool(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat`, pushTok)); dec != "deny" {
		t.Fatalf("Case 4: stale push override PreToolUse expected deny, got %s", dec)
	}
	if out, err := runGitCmd(repoDir, sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + pushTok}, "push", "origin", "feat"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("Case 4: real git push origin feat with stale pushTok expected CrossVerify denial, err=%v out=%q", err, out)
	}
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/feat", featCommit1)
}
