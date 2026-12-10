package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/cli"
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

// =============================================================================
// Subprocess Helpers (Real OS ConPTY/PTY TTY + Mid-Flight Confined Revocation)
// =============================================================================

// TestPhase10E2ECLIHelper runs cli.Run inside a real OS terminal (ConPTY on Windows,
// PTY on macOS/Linux) when invoked by runInRealTerminal. Standard `go test` runs
// return immediately because GO_WANT_PHASE10_E2E_CLI_HELPER is unset.
func TestPhase10E2ECLIHelper(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE10_E2E_CLI_HELPER") != "1" {
		return
	}
	dashIdx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 || dashIdx+1 >= len(os.Args) {
		os.Exit(2)
	}
	cliArgs := os.Args[dashIdx+1:]

	var stdoutBuf bytes.Buffer
	var stdoutWriter io.Writer = os.Stdout
	outCapturePath := strings.TrimSpace(os.Getenv("PHASE10_E2E_CLI_STDOUT_FILE"))
	if outCapturePath != "" {
		stdoutWriter = io.MultiWriter(os.Stdout, &stdoutBuf)
	}
	code := cli.Run(context.Background(), cliArgs, os.Stdin, stdoutWriter, os.Stderr)
	if outCapturePath != "" {
		_ = os.WriteFile(outCapturePath, stdoutBuf.Bytes(), 0o600)
	}
	os.Exit(code)
}

// TestPhase10E2EMidFlightRevokeHelper acts as a trusted confined VerifyCommand that
// revokes an active ObjectiveGrantRecord mid-flight between Step 4 admission and
// Step 9 pre-promotion revalidation, proving Step 9 halts with AWAITING_APPROVAL
// and writes zero live bytes.
func TestPhase10E2EMidFlightRevokeHelper(t *testing.T) {
	dashIdx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 || dashIdx+5 >= len(os.Args) {
		return
	}
	if os.Args[dashIdx+1] != "midflight-revoke" {
		return
	}
	sessDir := os.Args[dashIdx+2]
	wsHash := os.Args[dashIdx+3]
	grantID := os.Args[dashIdx+4]
	markerFile := os.Args[dashIdx+5]

	leaseStore := session.NewExecutionLeaseStore(sessDir)
	if _, err := leaseStore.RevokeObjectiveGrant(wsHash, grantID, "user revoked objective grant mid-flight", time.Now().UTC()); err != nil {
		fmt.Fprintf(os.Stderr, "midflight revoke failed: %v\n", err)
		os.Exit(3)
	}
	if err := os.WriteFile(markerFile, []byte("revoked_midflight"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write marker failed: %v\n", err)
		os.Exit(4)
	}
	os.Exit(0)
}

// =============================================================================
// Shared Phase 10 Cross-Platform Test Helpers
// =============================================================================

var (
	p10GoEnvOnce  sync.Once
	p10GoCache    string
	p10GoModCache string
	p10GoPath     string
)

func p10CaptureHostGoCaches() {
	p10GoEnvOnce.Do(func() {
		query := func(key string) string {
			if v := strings.TrimSpace(os.Getenv(key)); v != "" {
				return v
			}
			out, err := exec.Command("go", "env", key).Output()
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(out))
		}
		p10GoCache = query("GOCACHE")
		p10GoModCache = query("GOMODCACHE")
		p10GoPath = query("GOPATH")
	})
}

func p10CanonDir(t *testing.T, dir string) string {
	t.Helper()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(dir)
}

// p10IsolateEnv isolates all CrossVerify, Git hook, and OS-homed operator config
// environment variables so tests never leak ambient user configs/secrets while
// preserving Go build/module caches for fast confined `go test ./...`.
func p10IsolateEnv(t *testing.T) (fakeHome, fakeAppData string) {
	t.Helper()
	p10CaptureHostGoCaches()
	if p10GoCache != "" {
		t.Setenv("GOCACHE", p10GoCache)
	}
	if p10GoModCache != "" {
		t.Setenv("GOMODCACHE", p10GoModCache)
	}
	if p10GoPath != "" {
		t.Setenv("GOPATH", p10GoPath)
	}

	isoRoot := p10CanonDir(t, t.TempDir())
	fakeHome = filepath.Join(isoRoot, "home")
	fakeAppData = filepath.Join(isoRoot, "appdata")
	fakeXDG := filepath.Join(isoRoot, "xdg")
	for _, d := range []string{fakeHome, fakeAppData, fakeXDG} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("APPDATA", fakeAppData)
	t.Setenv("XDG_CONFIG_HOME", fakeXDG)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(isoRoot, "isolated_config.yaml"))
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(isoRoot, "isolated_sessions"))
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "")
	t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", "")
	t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")
	return fakeHome, fakeAppData
}

func p10WriteFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return full
}

func p10RunGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmdArgs := args
	if strings.TrimSpace(dir) != "" {
		cmdArgs = append([]string{"-C", dir}, args...)
	}
	cmd := exec.Command("git", cmdArgs...)
	cmd.Env = append(sandbox.HardenedGitEnv(),
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Phase10 E2E",
		"GIT_AUTHOR_EMAIL=phase10-e2e@crossverify.local",
		"GIT_COMMITTER_NAME=Phase10 E2E",
		"GIT_COMMITTER_EMAIL=phase10-e2e@crossverify.local",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func p10InitGoRepo(t *testing.T, branch string, files map[string]string) string {
	t.Helper()
	repo := p10CanonDir(t, filepath.Join(t.TempDir(), "repo"))
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	p10RunGit(t, repo, "init", "-b", "main")
	p10RunGit(t, repo, "config", "user.name", "Phase10 E2E")
	p10RunGit(t, repo, "config", "user.email", "phase10-e2e@crossverify.local")
	p10RunGit(t, repo, "config", "commit.gpgsign", "false")
	p10RunGit(t, repo, "config", "core.autocrlf", "false")

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, rel := range keys {
		p10WriteFile(t, repo, rel, files[rel])
	}
	p10RunGit(t, repo, "add", ".")
	p10RunGit(t, repo, "commit", "-m", "initial commit")
	if branch != "" && branch != "main" {
		p10RunGit(t, repo, "checkout", "-b", branch)
	}
	return repo
}

func p10NewService(t *testing.T, cfg *config.Config, sessionsDir string) (*orchestrator.Service, *session.Store) {
	t.Helper()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("session.NewStore(%s): %v", sessionsDir, err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	multi := engine.NewMultiProviderEngineWithRegistry(cfg, reg.Providers(), pb)
	reg.Register(multi)
	multi.RegisterAliases(reg)
	return orchestrator.New(cfg, store, reg, pb), store
}

func p10WriteOpenAIJSON(w http.ResponseWriter, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "stop",
			"message":       map[string]any{"role": "assistant", "content": string(raw)},
		}},
		"usage": map[string]any{
			"prompt_tokens":     120,
			"completion_tokens": 60,
			"total_tokens":      180,
		},
	})
}

func p10WriteAnthropicJSON(w http.ResponseWriter, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"stop_reason": "end_turn",
		"content":     []map[string]any{{"type": "text", "text": string(raw)}},
		"usage": map[string]any{
			"input_tokens":  120,
			"output_tokens": 60,
		},
	})
}

type p10FileSnapshot struct {
	IsDir   bool
	SHA256  string
	ModNano int64
}

func p10SnapshotDirTree(t *testing.T, root string) map[string]p10FileSnapshot {
	t.Helper()
	out := map[string]p10FileSnapshot{}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return out
	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		info, ierr := os.Stat(p)
		if ierr != nil {
			return ierr
		}
		if d.IsDir() {
			out[rel] = p10FileSnapshot{IsDir: true, ModNano: info.ModTime().UnixNano()}
			return nil
		}
		data, rferr := os.ReadFile(p)
		if rferr != nil {
			return rferr
		}
		out[rel] = p10FileSnapshot{
			IsDir:   false,
			SHA256:  types.SHA256Hex(data),
			ModNano: info.ModTime().UnixNano(),
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

func p10DiffSnapshots(before, after map[string]p10FileSnapshot) string {
	var diffs []string
	for k, bv := range before {
		av, ok := after[k]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("deleted %s", k))
			continue
		}
		if bv != av {
			diffs = append(diffs, fmt.Sprintf("changed %s (before=%+v after=%+v)", k, bv, av))
		}
	}
	for k, av := range after {
		if _, ok := before[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("created %s (%+v)", k, av))
		}
	}
	slices.Sort(diffs)
	return strings.Join(diffs, "; ")
}

func p10RunCLIInRealTTY(
	t *testing.T,
	cliArgs []string,
	workDir string,
	extraEnv []string,
	steps []terminalStep,
) (int, string, []byte) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	stdoutCapture := filepath.Join(p10CanonDir(t, t.TempDir()), "tty_stdout.txt")

	env := append([]string{}, os.Environ()...)
	env = append(env,
		"GO_WANT_PHASE10_E2E_CLI_HELPER=1",
		"PHASE10_E2E_CLI_STDOUT_FILE="+stdoutCapture,
	)
	env = append(env, extraEnv...)

	args := append([]string{"-test.run=^TestPhase10E2ECLIHelper$", "--"}, cliArgs...)
	code, termOut, runErr := runInRealTerminal(t, exe, args, workDir, env, steps)
	if runErr != nil {
		t.Fatalf("runInRealTerminal(%v) failed: %v\nterminal output:\n%s", cliArgs, runErr, termOut)
	}
	captured, _ := os.ReadFile(stdoutCapture)
	return code, termOut, captured
}

func p10HookArrayContainsCmd(arr []any, wantCmd string) bool {
	for _, entry := range arr {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if cmd, _ := m["command"].(string); cmd == wantCmd {
			return true
		}
		if nested, ok := m["hooks"].([]any); ok {
			for _, h := range nested {
				hm, ok := h.(map[string]any)
				if ok && hm["command"] == wantCmd {
					return true
				}
			}
		}
	}
	return false
}

func p10ExtractFirstHookCommand(t *testing.T, arr []any, label string) string {
	t.Helper()
	if len(arr) == 0 {
		t.Fatalf("%s hook array is empty", label)
	}
	entry, ok := arr[0].(map[string]any)
	if !ok {
		t.Fatalf("%s[0] is not a JSON object: %#v", label, arr[0])
	}
	if cmd, ok := entry["command"].(string); ok && strings.TrimSpace(cmd) != "" {
		return cmd
	}
	if nested, ok := entry["hooks"].([]any); ok && len(nested) > 0 {
		if hm, ok := nested[0].(map[string]any); ok {
			if cmd, ok := hm["command"].(string); ok && strings.TrimSpace(cmd) != "" {
				return cmd
			}
		}
	}
	t.Fatalf("%s[0] missing command string: %#v", label, entry)
	return ""
}

func p10ParseInstalledHookCLIArgs(t *testing.T, cmdStr, wantBin string) []string {
	t.Helper()
	trimmed := strings.TrimSpace(cmdStr)
	if trimmed == "" {
		t.Fatalf("installed hook command is empty")
	}
	var gotBin, rest string
	if strings.HasPrefix(trimmed, `"`) {
		endQuote := strings.Index(trimmed[1:], `"`)
		if endQuote < 0 {
			t.Fatalf("unterminated quoted binary in installed hook command: %q", cmdStr)
		}
		gotBin = trimmed[1 : 1+endQuote]
		rest = strings.TrimSpace(trimmed[2+endQuote:])
	} else {
		idx := strings.IndexAny(trimmed, " \t")
		if idx < 0 {
			t.Fatalf("installed hook command missing CLI arguments: %q", cmdStr)
		}
		gotBin = trimmed[:idx]
		rest = strings.TrimSpace(trimmed[idx+1:])
	}
	if wantBin != "" && gotBin != wantBin {
		t.Fatalf("installed hook binary = %q, want %q (command: %q)", gotBin, wantBin, cmdStr)
	}
	args := strings.Fields(rest)
	if len(args) == 0 {
		t.Fatalf("installed hook command has empty CLI args: %q", cmdStr)
	}
	return args
}

// p10NewCrossPlatformSandboxWrapper creates a real cross-platform sandbox wrapper script
// (.cmd on Windows invoked via cmd.exe /d /c call, executable #!/bin/sh script on Unix)
// that validates {staging_dir}/{staging_tmp} expansion, executes inside {staging_dir},
// binds temporary environment variables to {staging_tmp}, and propagates the command exit code.
func p10NewCrossPlatformSandboxWrapper(t *testing.T) []string {
	t.Helper()
	wrapDir := p10CanonDir(t, t.TempDir())
	if runtime.GOOS == "windows" {
		scriptPath := filepath.Join(wrapDir, "sandbox_wrapper.cmd")
		script := strings.Join([]string{
			"@echo off",
			"setlocal",
			`set "STAGE_DIR=%~1"`,
			`set "STAGE_TMP=%~2"`,
			"shift",
			"shift",
			`if "%STAGE_DIR%"=="" exit /b 91`,
			`if "%STAGE_TMP%"=="" exit /b 92`,
			`cd /d "%STAGE_DIR%" || exit /b 93`,
			`set "TMP=%STAGE_TMP%"`,
			`set "TEMP=%STAGE_TMP%"`,
			`"%~1" %2 %3 %4 %5 %6 %7 %8 %9`,
			"exit /b %ERRORLEVEL%",
		}, "\r\n") + "\r\n"
		if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
			t.Fatalf("write windows sandbox wrapper script: %v", err)
		}
		return []string{"cmd.exe", "/d", "/c", "call", scriptPath, "{staging_dir}", "{staging_tmp}"}
	}
	scriptPath := filepath.Join(wrapDir, "sandbox_wrapper.sh")
	script := strings.Join([]string{
		"#!/bin/sh",
		"set -eu",
		`stage_dir="$1"`,
		`stage_tmp="$2"`,
		"shift 2",
		`cd "$stage_dir"`,
		`export TMPDIR="$stage_tmp"`,
		`export TMP="$stage_tmp"`,
		`export TEMP="$stage_tmp"`,
		`exec "$@"`,
	}, "\n") + "\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write unix sandbox wrapper script: %v", err)
	}
	return []string{"/bin/sh", scriptPath, "{staging_dir}", "{staging_tmp}"}
}

// =============================================================================
// Scenario 1: Full Zero-Friction 10-Step Realistic Host Coding Agent Lifecycle
// =============================================================================

func TestPhase10E2E_Scenario1_FullZeroFriction10StepLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p10IsolateEnv(t)
	ctx := context.Background()

	// Host coding agent is Google/Antigravity family -> both openai and anthropic are
	// distinct external reviewer families across hooks, review CLI, and workflow status.
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")
	const liveOpenAISecret = "sk-p10-e2e-openai-live-secret-NEVER-PERSIST-111"
	const liveAnthropicSecret = "sk-ant-p10-e2e-anthropic-live-secret-NEVER-PERSIST-222"
	t.Setenv("TEST_OPENAI_KEY", liveOpenAISecret)
	t.Setenv("TEST_ANTHROPIC_KEY", liveAnthropicSecret)

	// Initialize realistic Go workspace on feature branch (zero remote -> zero GitHub upload).
	repo := p10InitGoRepo(t, "feat/discount-validation", map[string]string{
		"go.mod": "module example.com/p10discount\n\ngo 1.24\n",
		"discount.go": strings.Join([]string{
			"package discount",
			"",
			"// ApplyDiscount returns the baseline price in cents.",
			"func ApplyDiscount(priceCents, pct int) (int, error) {",
			"\treturn priceCents, nil",
			"}",
		}, "\n") + "\n",
		"discount_test.go": strings.Join([]string{
			"package discount",
			"",
			"import \"testing\"",
			"",
			"func TestApplyDiscountBaseline(t *testing.T) {",
			"\tgot, err := ApplyDiscount(1000, 0)",
			"\tif err != nil || got != 1000 {",
			"\t\tt.Fatalf(\"got (%d, %v), want (1000, nil)\", got, err)",
			"\t}",
			"}",
		}, "\n") + "\n",
		"notes.txt":       "Discount module changelog:\n- v1 baseline\n",
		"pkg/sub/info.go": "package sub\n\nconst SubPkg = \"nested\"\n",
	})
	canonRepo, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(repo): %v", err)
	}
	sessDir := p10CanonDir(t, filepath.Join(t.TempDir(), "sessions"))
	cfgDir := p10CanonDir(t, t.TempDir())
	cfgPath := filepath.Join(cfgDir, "config.yaml")

	// Track provider interactions and task IDs for independent re-review binding.
	var (
		openAIAutoCalls    atomic.Int32
		openAIAuditCalls   atomic.Int32
		anthropicAutoCalls atomic.Int32
		reReviewTask1ID    atomic.Value
		reReviewTask2ID    atomic.Value
		sawRepairedSource  atomic.Bool
	)

	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		body := string(rawBody)

		// Distinguish independent code_delivery audit (tool-enabled) vs tool-free local auto-review.
		var reqObj struct {
			Tools    []any `json:"tools"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(rawBody, &reqObj)

		if len(reqObj.Tools) > 0 {
			hasToolResp := false
			for _, m := range reqObj.Messages {
				if m.Role == "tool" {
					hasToolResp = true
					if s, ok := m.Content.(string); ok && strings.Contains(s, "ErrInvalidDiscount") {
						sawRepairedSource.Store(true)
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if !hasToolResp {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "call_read_discount",
									"type": "function",
									"function": map[string]any{
										"name":      "read_file",
										"arguments": `{"path":"discount.go"}`,
									},
								},
								map[string]any{
									"id":   "call_read_discount_test",
									"type": "function",
									"function": map[string]any{
										"name":      "read_file",
										"arguments": `{"path":"discount_test.go"}`,
									},
								},
							},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 30, "total_tokens": 120},
				})
				return
			}
			openAIAuditCalls.Add(1)
			t1, _ := reReviewTask1ID.Load().(string)
			t2, _ := reReviewTask2ID.Load().(string)
			passJSON := fmt.Sprintf(`{"verdict":"PASS","summary":"Verified discount validation and boundary tests across discount.go and discount_test.go","derived_invariants":[{"id":"INV-DISC-1","description":"Discount percent stays in [0,100] and bulk divisor > 0","source_ref":"discount.go:10"}],"stage1_plan_checks":[{"requirement":"Task %s: Validate discount percentage bounds and bulk zero guard","status":"IMPLEMENTED","evidence":"discount.go:10"},{"requirement":"Task %s: Add boundary tests for negative, >100, and zero-count inputs","status":"IMPLEMENTED","evidence":"discount_test.go:12"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`, t1, t2)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": passJSON},
				}},
				"usage": map[string]any{"prompt_tokens": 140, "completion_tokens": 70, "total_tokens": 210},
			})
			return
		}

		// Local multi-model auto-review (DisableTools=true).
		openAIAutoCalls.Add(1)
		if strings.Contains(body, "DELIBERATE_BUG_UNVALIDATED_PCT") {
			p10WriteOpenAIJSON(w, map[string]any{
				"summary": "ApplyDiscount lacks percentage bounds check (negative or >100 pct).",
				"confirmed_issues": []map[string]any{{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Unbounded discount percentage allows negative or >100% discounts",
					"description":   "ApplyDiscount computes priceCents - (priceCents*pct)/100 without rejecting pct < 0 or pct > 100.",
					"file_path":     "discount.go",
					"line":          6,
					"suggested_fix": "Reject pct < 0 || pct > 100 with ErrInvalidDiscount.",
				}},
				"suggested_improvements": []map[string]any{{
					"severity":      "LOW",
					"category":      "testing",
					"title":         "Add boundary unit tests for discount limits",
					"description":   "Cover pct < 0, pct > 100, and zero bulk count in discount_test.go.",
					"file_path":     "discount_test.go",
					"line":          5,
					"suggested_fix": "Add table-driven boundary test cases.",
				}},
			})
			return
		}
		p10WriteOpenAIJSON(w, map[string]any{
			"summary":                "Repaired discount validation and boundary tests look clean.",
			"confirmed_issues":       []any{},
			"suggested_improvements": []any{},
		})
	}))
	defer openAISrv.Close()

	anthropicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		body := string(rawBody)
		anthropicAutoCalls.Add(1)
		if strings.Contains(body, "DELIBERATE_BUG_UNVALIDATED_PCT") {
			// Flag BOTH the shared bounds bug on line 6 AND an exclusive HIGH zero-division bug on line 14
			// so deterministic synthesis produces grounded ConfirmedIssues + cross-model Disagreement!
			p10WriteAnthropicJSON(w, map[string]any{
				"summary": "Found unbounded discount percentage and unguarded zero divisor in BulkUnitDiscount.",
				"confirmed_issues": []map[string]any{
					{
						"severity":      "CRITICAL",
						"category":      "bug",
						"title":         "Missing percentage range validation in ApplyDiscount",
						"description":   "Negative or >100 percentages corrupt invoice totals.",
						"file_path":     "discount.go",
						"line":          6,
						"suggested_fix": "Return ErrInvalidDiscount when pct < 0 || pct > 100.",
					},
					{
						"severity":      "HIGH",
						"category":      "reliability",
						"title":         "Division by zero panic in BulkUnitDiscount when count == 0",
						"description":   "BulkUnitDiscount divides totalCents by count without checking count <= 0.",
						"file_path":     "discount.go",
						"line":          14,
						"suggested_fix": "Guard count <= 0 before dividing.",
					},
				},
				"suggested_improvements": []any{},
			})
			return
		}
		p10WriteAnthropicJSON(w, map[string]any{
			"summary":                "All discount guards and tests verified clean.",
			"confirmed_issues":       []any{},
			"suggested_improvements": []any{},
		})
	}))
	defer anthropicSrv.Close()

	// -------------------------------------------------------------------------
	// Step 1: Non-destructive legacy config upgrade (`F-012`, `INV-9`)
	// -------------------------------------------------------------------------
	legacyYAML := fmt.Sprintf(`providers:
  openai_direct:
    type: openai_compat
    base_url: %q
    api_key: "${TEST_OPENAI_KEY}"
    api_format: openai_chat
    request_timeout_seconds: 20
  anthropic_direct:
    type: anthropic
    base_url: %q
    api_key: "${TEST_ANTHROPIC_KEY}"
    api_format: anthropic_messages
    request_timeout_seconds: 20
defaults:
  reviewer_count: 1
  max_rounds: 3
  max_turns_per_round: 16
git_policy:
  mode: protected
  protected_branches:
    - main
    - master
autonomy:
  mode: collaborative
  allow_writes: false
  allow_unconfined_test_subprocesses: true
auto_review:
  enabled: false
  debounce_seconds: 15
  min_changed_lines: 6
  max_reviewers: 2
  max_budget_usd_per_review: 0.15
models:
  - alias: gpt-reviewer
    family: openai
    provider: openai_direct
    engine: multi-provider
    model: "gpt-5.4"
    api_format: openai_chat
    pricing:
      fixed_per_call_usd: 0.01
  - alias: claude-reviewer
    family: anthropic
    provider: anthropic_direct
    engine: multi-provider
    model: "claude-sonnet-4-6"
    api_format: anthropic_messages
    pricing:
      fixed_per_call_usd: 0.01
projects:
  %q:
    verify_commands:
      go_test:
        cmd: ["go", "test", "./..."]
        timeout_seconds: 60
        execution_safe: true
`, openAISrv.URL+"/v1", anthropicSrv.URL, canonRepo)

	if err := os.WriteFile(cfgPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatalf("seed legacy config: %v", err)
	}

	var initOut, initErr bytes.Buffer
	initCode := cli.Run(ctx, []string{
		"init",
		"--workspace", repo,
		"--enable-auto-review",
		"--config", cfgPath,
	}, strings.NewReader(""), &initOut, &initErr)
	if initCode != 0 {
		t.Fatalf("Step 1 init --workspace failed: code=%d out=%q err=%q", initCode, initOut.String(), initErr.String())
	}

	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read upgraded config: %v", err)
	}
	diskCfgStr := string(rawBytes)
	if strings.Contains(diskCfgStr, liveOpenAISecret) || strings.Contains(diskCfgStr, liveAnthropicSecret) {
		t.Fatalf("INV-9 VIOLATION: upgraded config serialized live env secret to disk:\n%s", diskCfgStr)
	}
	if !strings.Contains(diskCfgStr, "${TEST_OPENAI_KEY}") || !strings.Contains(diskCfgStr, "${TEST_ANTHROPIC_KEY}") {
		t.Fatalf("INV-9 VIOLATION: upgraded config lost ${ENV} placeholders:\n%s", diskCfgStr)
	}
	upgradedRaw, err := config.LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw upgraded config: %v", err)
	}
	if upgradedRaw.Autonomy.AllowWrites {
		t.Fatalf("Step 1: workspace grant upgrade must preserve global allow_writes=false")
	}
	if !upgradedRaw.AutoReview.EffectiveAutoReviewEnabled() {
		t.Fatalf("Step 1: expected auto_review.enabled=true after --enable-auto-review")
	}
	if len(upgradedRaw.Autonomy.AuthorizedWorkspaces) != 1 || upgradedRaw.Autonomy.AuthorizedWorkspaces[0].WorkspaceHash != wsHash {
		t.Fatalf("Step 1: AuthorizedWorkspaces not upserted cleanly: %+v", upgradedRaw.Autonomy.AuthorizedWorkspaces)
	}
	if upgradedRaw.Providers["openai_direct"].APIKey != "${TEST_OPENAI_KEY}" ||
		upgradedRaw.Providers["anthropic_direct"].APIKey != "${TEST_ANTHROPIC_KEY}" {
		t.Fatalf("Step 1: providers corrupted: %+v", upgradedRaw.Providers)
	}
	if proj, ok := upgradedRaw.Projects[canonRepo]; !ok || !proj.VerifyCommands["go_test"].ExecutionSafe {
		t.Fatalf("Step 1: trusted go_test verify_command lost: ok=%v proj=%+v", ok, proj)
	}
	if upgradedRaw.GitPolicy.Mode != config.GitPolicyModeProtected {
		t.Fatalf("Step 1: git_policy.mode changed: %+v", upgradedRaw.GitPolicy)
	}

	// -------------------------------------------------------------------------
	// Step 2: Host installer fixtures (`F-004` — Antigravity, Claude, Codex)
	// -------------------------------------------------------------------------
	hooksDir := p10CanonDir(t, t.TempDir())
	binPath := "/usr/local/bin/crossverify"

	// 2a. Antigravity: preserves existing crossverify-commit-gate + unrelated hook; adds crossverify-workflow
	//     with flat PreInvocation, grouped PostToolUse, flat Stop.
	agyPath := filepath.Join(hooksDir, "agy_hooks.json")
	agyFixture, _ := json.MarshalIndent(map[string]any{
		"crossverify-commit-gate": map[string]any{
			"PreToolUse": []any{map[string]any{
				"matcher": "run_command",
				"hooks":   []any{map[string]any{"type": "command", "command": "/custom/crossverify hook pre-tool --format antigravity", "timeout": float64(15)}},
			}},
		},
		"unrelated-hook": map[string]any{
			"PostToolUse": []any{map[string]any{
				"matcher": "write_file",
				"hooks":   []any{map[string]any{"type": "command", "command": "my-linter", "timeout": float64(5)}},
			}},
		},
	}, "", "  ")
	if err := os.WriteFile(agyPath, agyFixture, 0o600); err != nil {
		t.Fatalf("write agy fixture: %v", err)
	}
	var hOut, hErr bytes.Buffer
	if code := cli.Run(ctx, []string{"hook", "install", "--host", "antigravity", "--binary", binPath, "--write", "--out", agyPath}, strings.NewReader(""), &hOut, &hErr); code != 0 {
		t.Fatalf("Step 2 Antigravity hook install failed: code=%d err=%s", code, hErr.String())
	}
	var agyMerged map[string]any
	agyRaw, _ := os.ReadFile(agyPath)
	if err := json.Unmarshal(agyRaw, &agyMerged); err != nil {
		t.Fatalf("unmarshal agy hooks: %v", err)
	}
	agyGate, ok := agyMerged["crossverify-commit-gate"].(map[string]any)
	if !ok {
		t.Fatalf("Step 2 Antigravity lost existing crossverify-commit-gate")
	}
	if _, ok := agyMerged["unrelated-hook"].(map[string]any); !ok {
		t.Fatalf("Step 2 Antigravity lost unrelated-hook")
	}
	agyWF, ok := agyMerged["crossverify-workflow"].(map[string]any)
	if !ok {
		t.Fatalf("Step 2 Antigravity missing crossverify-workflow: %#v", agyMerged)
	}
	preInvArr, ok := agyWF["PreInvocation"].([]any)
	if !ok || len(preInvArr) != 1 || preInvArr[0].(map[string]any)["hooks"] != nil {
		t.Fatalf("Step 2 Antigravity PreInvocation must be flat array: %#v", agyWF["PreInvocation"])
	}
	postToolArr, ok := agyWF["PostToolUse"].([]any)
	if !ok || len(postToolArr) != 1 || postToolArr[0].(map[string]any)["hooks"] == nil {
		t.Fatalf("Step 2 Antigravity PostToolUse must be grouped array: %#v", agyWF["PostToolUse"])
	}
	stopArr, ok := agyWF["Stop"].([]any)
	if !ok || len(stopArr) != 1 || stopArr[0].(map[string]any)["hooks"] != nil {
		t.Fatalf("Step 2 Antigravity Stop must be flat array: %#v", agyWF["Stop"])
	}

	// Execute the ACTUAL installed Antigravity hook commands directly with real Antigravity payloads
	// and assert strict Antigravity protojson wire outputs (Batch 3 F-005).
	agyPreToolArr, ok := agyGate["PreToolUse"].([]any)
	if !ok || len(agyPreToolArr) != 1 {
		t.Fatalf("Step 2a Antigravity crossverify-commit-gate PreToolUse unexpected: %#v", agyGate["PreToolUse"])
	}
	agyPreToolArgs := p10ParseInstalledHookCLIArgs(t, p10ExtractFirstHookCommand(t, agyPreToolArr, "Antigravity PreToolUse"), "/custom/crossverify")
	agyPreInvArgs := p10ParseInstalledHookCLIArgs(t, p10ExtractFirstHookCommand(t, preInvArr, "Antigravity PreInvocation"), binPath)
	agyPostToolArgs := p10ParseInstalledHookCLIArgs(t, p10ExtractFirstHookCommand(t, postToolArr, "Antigravity PostToolUse"), binPath)
	agyStopArgs := p10ParseInstalledHookCLIArgs(t, p10ExtractFirstHookCommand(t, stopArr, "Antigravity Stop"), binPath)
	if !slices.Equal(agyPreToolArgs, []string{"hook", "pre-tool", "--format", "antigravity"}) ||
		!slices.Equal(agyPreInvArgs, []string{"hook", "pre-invocation", "--format", "antigravity"}) ||
		!slices.Equal(agyPostToolArgs, []string{"hook", "post-tool", "--format", "antigravity"}) ||
		!slices.Equal(agyStopArgs, []string{"hook", "stop", "--format", "antigravity"}) {
		t.Fatalf("Step 2a unexpected parsed Antigravity hook args: preTool=%v preInv=%v postTool=%v stop=%v",
			agyPreToolArgs, agyPreInvArgs, agyPostToolArgs, agyStopArgs)
	}

	t.Run("antigravity_installed_hooks_protocol_delivery", func(t *testing.T) {
		agySessDir := p10CanonDir(t, filepath.Join(t.TempDir(), "agy_sessions"))
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", agySessDir)
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

		// 1. Installed Antigravity PreToolUse: allowed & denied commands return exit 0 + strict JSON decision.
		agyAllowPreTool, _ := json.Marshal(map[string]any{
			"hookEventName":  "PreToolUse",
			"cwd":            repo,
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "run_command",
				"args": map[string]any{"CommandLine": "git status"},
			},
		})
		var agOut, agErr bytes.Buffer
		if code := cli.Run(ctx, agyPreToolArgs, bytes.NewReader(agyAllowPreTool), &agOut, &agErr); code != 0 || agErr.Len() != 0 {
			t.Fatalf("Antigravity PreToolUse allow failed: code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
		var agAllowResp map[string]string
		if err := json.Unmarshal(agOut.Bytes(), &agAllowResp); err != nil || agAllowResp["decision"] != "allow" || len(agAllowResp) != 1 {
			t.Fatalf("Antigravity PreToolUse allow unexpected wire JSON: %q err=%v", agOut.String(), err)
		}

		agyDenyPreTool, _ := json.Marshal(map[string]any{
			"hookEventName":  "PreToolUse",
			"cwd":            repo,
			"workspacePaths": []string{repo},
			"toolCall": map[string]any{
				"name": "run_command",
				"args": map[string]any{"CommandLine": "crossverify tasks approve --audit aud_x --task tsk_1"},
			},
		})
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyPreToolArgs, bytes.NewReader(agyDenyPreTool), &agOut, &agErr); code != 0 || agErr.Len() != 0 {
			t.Fatalf("Antigravity PreToolUse deny expected exit 0 + empty stderr, got code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
		var agDenyResp map[string]string
		if err := json.Unmarshal(agOut.Bytes(), &agDenyResp); err != nil ||
			agDenyResp["decision"] != "deny" ||
			!strings.Contains(agDenyResp["reason"], "CrossVerify policy") ||
			!strings.Contains(strings.ToLower(agDenyResp["reason"]), "self-approve") {
			t.Fatalf("Antigravity PreToolUse deny unexpected wire JSON: %q err=%v", agOut.String(), err)
		}

		// 2. Installed Antigravity PreInvocation when idle -> exit 0 + strict protojson {}.
		agyPreInvPayload, _ := json.Marshal(map[string]any{
			"conversationId": "conv-ag-p10-e2e",
			"workspacePaths": []string{repo},
			"cwd":            repo,
			"hookEventName":  "PreInvocation",
			"invocationNum":  1,
			"lastUserInput":  "Continue discount validation work",
		})
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyPreInvArgs, bytes.NewReader(agyPreInvPayload), &agOut, &agErr); code != 0 || agErr.Len() != 0 {
			t.Fatalf("Antigravity idle PreInvocation failed: code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
		if strings.TrimSpace(agOut.String()) != "{}" {
			t.Fatalf("Antigravity idle PreInvocation must emit strict protojson {}, got %q", agOut.String())
		}

		// 3. Seed an unread digest-verified AutoReviewReport in agySessDir for repo.
		agyAutoStore := session.NewAutoReviewStore(agySessDir)
		const agySnapID = "revsnap_v1:agy_installed_hook_unread"
		tok, gen, claimed, _, err := agyAutoStore.ClaimPendingReview(wsHash, canonRepo, agySnapID, os.Getpid(), time.Minute, time.Time{})
		if err != nil || !claimed {
			t.Fatalf("Antigravity test ClaimPendingReview: claimed=%v err=%v", claimed, err)
		}
		agySeedRep := &types.AutoReviewReport{
			SchemaVersion:   types.AutoReviewSchemaVersion,
			ReviewID:        "arev_agy_e2e_1",
			WorkspaceHash:   wsHash,
			WorkspacePath:   canonRepo,
			SnapshotID:      agySnapID,
			Generation:      gen,
			Status:          "completed",
			ReasoningStatus: types.ReasoningStatusMultiModel,
			ModelsUsed:      []string{"gpt-reviewer", "claude-reviewer"},
			ChangedFiles:    []string{"discount.go"},
			ConfirmedIssues: []types.AutoReviewFinding{{
				ID:           "agy_f1",
				Severity:     "HIGH",
				Title:        "Antigravity E2E advisory: missing discount bounds",
				FilePath:     "discount.go",
				Line:         6,
				Grounded:     true,
				SuggestedFix: "Validate pct in [0,100].",
			}},
			PrimarySynthesis: "Discount validation bounds missing.",
			CreatedAt:        time.Now().UTC(),
		}
		if _, _, err := agyAutoStore.CompleteClaim(wsHash, tok, agySeedRep, time.Time{}); err != nil {
			t.Fatalf("Antigravity test CompleteClaim: %v", err)
		}
		if err := agyAutoStore.ReleaseClaim(wsHash, tok, false, time.Time{}); err != nil {
			t.Fatalf("Antigravity test ReleaseClaim: %v", err)
		}

		// 4. Installed Antigravity PostToolUse: MUST emit strict protojson {} AND leave unread advisory intact for PreInvocation!
		agyPostToolPayload, _ := json.Marshal(map[string]any{
			"conversationId": "conv-ag-p10-e2e",
			"workspacePaths": []string{repo},
			"cwd":            repo,
			"hookEventName":  "PostToolUse",
			"toolCall": map[string]any{
				"id":   "toolu_agy_1",
				"name": "edit_file",
				"args": map[string]any{"Path": filepath.Join(repo, "discount.go")},
			},
			"error": "",
		})
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyPostToolArgs, bytes.NewReader(agyPostToolPayload), &agOut, &agErr); code != 0 || agErr.Len() != 0 {
			t.Fatalf("Antigravity PostToolUse failed: code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
		if strings.TrimSpace(agOut.String()) != "{}" {
			t.Fatalf("Antigravity PostToolUse MUST emit exact strict protojson {}, got %q", agOut.String())
		}
		if stAfterPT, lerr := agyAutoStore.LoadStateArtifactFree(wsHash); lerr != nil || stAfterPT == nil || stAfterPT.LatestReview == nil || stAfterPT.LatestReview.DeliveredToHost {
			t.Fatalf("Antigravity PostToolUse must NOT consume unread advisory before PreInvocation: state=%+v err=%v", stAfterPT, lerr)
		}

		// 5. Installed Antigravity PreInvocation with unread advisory -> strict protojson injectSteps[0].systemMessage.systemMessage!
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyPreInvArgs, bytes.NewReader(agyPreInvPayload), &agOut, &agErr); code != 0 || agErr.Len() != 0 {
			t.Fatalf("Antigravity PreInvocation advisory delivery failed: code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
		var rawPreInvObj map[string]any
		if err := json.Unmarshal(agOut.Bytes(), &rawPreInvObj); err != nil || len(rawPreInvObj) != 1 || rawPreInvObj["injectSteps"] == nil {
			t.Fatalf("Antigravity PreInvocation must emit strict protojson with ONLY injectSteps key, got %q err=%v", agOut.String(), err)
		}
		var agyPreInvWire struct {
			InjectSteps []struct {
				SystemMessage *struct {
					SystemMessage string `json:"systemMessage"`
				} `json:"systemMessage"`
			} `json:"injectSteps"`
		}
		if err := json.Unmarshal(agOut.Bytes(), &agyPreInvWire); err != nil ||
			len(agyPreInvWire.InjectSteps) != 1 ||
			agyPreInvWire.InjectSteps[0].SystemMessage == nil ||
			!strings.Contains(agyPreInvWire.InjectSteps[0].SystemMessage.SystemMessage, "Antigravity E2E advisory: missing discount bounds") ||
			!strings.Contains(agyPreInvWire.InjectSteps[0].SystemMessage.SystemMessage, "discount.go") {
			t.Fatalf("Antigravity PreInvocation unexpected injectSteps payload: %q err=%v", agOut.String(), err)
		}
		if stAfterPI, lerr := agyAutoStore.LoadStateArtifactFree(wsHash); lerr != nil || !stAfterPI.LatestReview.DeliveredToHost || !session.HasDeliveredSnapshot(stAfterPI, agySnapID) {
			t.Fatalf("Antigravity PreInvocation did not mark advisory delivered: state=%+v err=%v", stAfterPI, lerr)
		}

		// 6. Repeat Antigravity PreInvocation on same delivered snapshot -> deduped strict protojson {}.
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyPreInvArgs, bytes.NewReader(agyPreInvPayload), &agOut, &agErr); code != 0 || strings.TrimSpace(agOut.String()) != "{}" {
			t.Fatalf("Antigravity repeat PreInvocation expected exit 0 + {}, got code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}

		// 7. Installed Antigravity Stop: idle clean repo -> {}; dirty repo with matching unread confirmed issue ->
		//    {} when continuationActive=true, {"decision":"continue","reason":"..."} once when continuationActive=false, then {}.
		agyIdleStopPayload, _ := json.Marshal(map[string]any{
			"conversationId":     "conv-ag-p10-e2e",
			"workspacePaths":     []string{repo},
			"cwd":                repo,
			"hookEventName":      "Stop",
			"continuationActive": false,
			"terminationReason":  "NO_TOOL_CALL",
			"error":              "",
		})
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyStopArgs, bytes.NewReader(agyIdleStopPayload), &agOut, &agErr); code != 0 || strings.TrimSpace(agOut.String()) != "{}" {
			t.Fatalf("Antigravity idle Stop expected exit 0 + {}, got code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}

		agyStopRepo := p10InitGoRepo(t, "feat/agy-stop-proto", map[string]string{
			"go.mod":  "module example.com/agystop\n\ngo 1.24\n",
			"calc.go": "package agystop\n\nfunc Divide(a, b int) int {\n\tif b == 0 { return 0 }\n\treturn a / b\n}\n",
		})
		p10WriteFile(t, agyStopRepo, "calc.go", "package agystop\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\n")
		canonStopRepo, stopWSHash, err := config.WorkspaceIdentity(agyStopRepo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity(agyStopRepo): %v", err)
		}
		loadedAgyCfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load(cfgPath) for Antigravity Stop test: %v", err)
		}
		arCfg := loadedAgyCfg.AutoReview.ResolveAutoReviewConfig()
		stopSB, err := sandbox.New(agyStopRepo, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New(agyStopRepo): %v", err)
		}
		stopSnap, err := orchestrator.CollectLocalReviewSnapshot(ctx, stopSB, arCfg.ExcludeGlobs, arCfg.MaxDiffBytes)
		if err != nil || stopSnap.Clean || stopSnap.CanonicalSnapshotID == "" {
			t.Fatalf("CollectLocalReviewSnapshot(agyStopRepo): snap=%+v err=%v", stopSnap, err)
		}
		sTok, sGen, sClaimed, _, err := agyAutoStore.ClaimPendingReview(stopWSHash, canonStopRepo, stopSnap.CanonicalSnapshotID, os.Getpid(), time.Minute, time.Time{})
		if err != nil || !sClaimed {
			t.Fatalf("ClaimPendingReview(agyStopRepo): claimed=%v err=%v", sClaimed, err)
		}
		if _, _, err := agyAutoStore.CompleteClaim(stopWSHash, sTok, &types.AutoReviewReport{
			SchemaVersion:   types.AutoReviewSchemaVersion,
			ReviewID:        "arev_agy_stop_1",
			WorkspaceHash:   stopWSHash,
			WorkspacePath:   canonStopRepo,
			SnapshotID:      stopSnap.CanonicalSnapshotID,
			Generation:      sGen,
			Status:          "completed",
			ReasoningStatus: types.ReasoningStatusMultiModel,
			ModelsUsed:      []string{"gpt-reviewer"},
			ChangedFiles:    []string{"calc.go"},
			ConfirmedIssues: []types.AutoReviewFinding{{
				ID:           "agy_stop_f1",
				Severity:     "HIGH",
				Title:        "Antigravity Stop advisory: zero divisor in Divide",
				FilePath:     "calc.go",
				Line:         4,
				Grounded:     true,
				SuggestedFix: "Restore b == 0 guard.",
			}},
			PrimarySynthesis: "Division by zero regression in calc.go.",
			CreatedAt:        time.Now().UTC(),
		}, time.Time{}); err != nil {
			t.Fatalf("CompleteClaim(agyStopRepo): %v", err)
		}
		if err := agyAutoStore.ReleaseClaim(stopWSHash, sTok, false, time.Time{}); err != nil {
			t.Fatalf("ReleaseClaim(agyStopRepo): %v", err)
		}

		// continuationActive=true MUST suppress loop and return {}.
		agyStopContTrue, _ := json.Marshal(map[string]any{
			"conversationId":     "conv-ag-stop-1",
			"workspacePaths":     []string{agyStopRepo},
			"cwd":                agyStopRepo,
			"hookEventName":      "Stop",
			"continuationActive": true,
			"terminationReason":  "NO_TOOL_CALL",
		})
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyStopArgs, bytes.NewReader(agyStopContTrue), &agOut, &agErr); code != 0 || strings.TrimSpace(agOut.String()) != "{}" {
			t.Fatalf("Antigravity Stop continuationActive=true expected exit 0 + {}, got code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}

		// continuationActive=false MUST emit strict protojson {"decision":"continue","reason":"..."} once.
		agyStopContFalse, _ := json.Marshal(map[string]any{
			"conversationId":     "conv-ag-stop-1",
			"workspacePaths":     []string{agyStopRepo},
			"cwd":                agyStopRepo,
			"hookEventName":      "Stop",
			"continuationActive": false,
			"terminationReason":  "NO_TOOL_CALL",
		})
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyStopArgs, bytes.NewReader(agyStopContFalse), &agOut, &agErr); code != 0 || agErr.Len() != 0 {
			t.Fatalf("Antigravity Stop continuationActive=false failed: code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
		var stopRespObj map[string]any
		if err := json.Unmarshal(agOut.Bytes(), &stopRespObj); err != nil ||
			len(stopRespObj) != 2 ||
			stopRespObj["decision"] != "continue" ||
			!strings.Contains(fmt.Sprint(stopRespObj["reason"]), "Antigravity Stop advisory: zero divisor in Divide") {
			t.Fatalf("Antigravity Stop unexpected strict protojson response: %q err=%v", agOut.String(), err)
		}

		// Repeat Stop on same already-delivered snapshot -> exact {}.
		agOut.Reset()
		agErr.Reset()
		if code := cli.Run(ctx, agyStopArgs, bytes.NewReader(agyStopContFalse), &agOut, &agErr); code != 0 || strings.TrimSpace(agOut.String()) != "{}" {
			t.Fatalf("Antigravity repeat Stop expected exit 0 + {}, got code=%d out=%q err=%q", code, agOut.String(), agErr.String())
		}
	})

	// 2b. Claude: preserves existing keys & hooks, adds all 4 verified events.
	claudePath := filepath.Join(hooksDir, "claude_settings.json")
	claudeFixture, _ := json.MarshalIndent(map[string]any{
		"model":       "claude-opus-4-6",
		"permissions": map[string]any{"allow": []any{"Read"}},
		"hooks": map[string]any{
			"PreToolUse": []any{map[string]any{
				"matcher": "Bash",
				"hooks":   []any{map[string]any{"type": "command", "command": "existing-claude-hook.sh", "timeout": float64(5)}},
			}},
		},
	}, "", "  ")
	if err := os.WriteFile(claudePath, claudeFixture, 0o600); err != nil {
		t.Fatalf("write claude fixture: %v", err)
	}
	hOut.Reset()
	hErr.Reset()
	if code := cli.Run(ctx, []string{"hook", "install", "--host", "claude", "--binary", binPath, "--write", "--out", claudePath}, strings.NewReader(""), &hOut, &hErr); code != 0 {
		t.Fatalf("Step 2 Claude hook install failed: code=%d err=%s", code, hErr.String())
	}
	var claudeMerged map[string]any
	claudeRaw, _ := os.ReadFile(claudePath)
	if err := json.Unmarshal(claudeRaw, &claudeMerged); err != nil {
		t.Fatalf("unmarshal claude settings: %v", err)
	}
	if claudeMerged["model"] != "claude-opus-4-6" || claudeMerged["permissions"] == nil {
		t.Fatalf("Step 2 Claude lost existing top-level keys: %#v", claudeMerged)
	}
	claudeHooks := claudeMerged["hooks"].(map[string]any)
	if !p10HookArrayContainsCmd(claudeHooks["PreToolUse"].([]any), "existing-claude-hook.sh") ||
		!p10HookArrayContainsCmd(claudeHooks["PreToolUse"].([]any), binPath+" hook pre-tool --format claude") {
		t.Fatalf("Step 2 Claude PreToolUse missing preserved or installed hook: %#v", claudeHooks["PreToolUse"])
	}
	for _, ev := range []string{"PreToolUse", "UserPromptSubmit", "PostToolUse", "Stop"} {
		if arr, ok := claudeHooks[ev].([]any); !ok || len(arr) == 0 {
			t.Fatalf("Step 2 Claude missing verified event %s", ev)
		}
	}

	// 2c. Codex: default installs verified PreToolUse ONLY; --include-experimental adds lifecycle events.
	codexPath := filepath.Join(hooksDir, "codex_hooks.json")
	hOut.Reset()
	hErr.Reset()
	if code := cli.Run(ctx, []string{"hook", "install", "--host", "codex", "--binary", binPath, "--write", "--out", codexPath}, strings.NewReader(""), &hOut, &hErr); code != 0 {
		t.Fatalf("Step 2 Codex default hook install failed: code=%d err=%s", code, hErr.String())
	}
	var codexDef map[string]any
	codexDefRaw, _ := os.ReadFile(codexPath)
	if err := json.Unmarshal(codexDefRaw, &codexDef); err != nil {
		t.Fatalf("unmarshal codex default: %v", err)
	}
	codexDefHooks := codexDef["hooks"].(map[string]any)
	codexPreToolArr, ok := codexDefHooks["PreToolUse"].([]any)
	if !ok || len(codexPreToolArr) != 1 || len(codexDefHooks) != 1 {
		t.Fatalf("Step 2 Codex default must install ONLY PreToolUse (1 entry), got %#v", codexDefHooks)
	}
	for _, expEv := range []string{"UserPromptSubmit", "PostToolUse", "Stop"} {
		if _, exists := codexDefHooks[expEv]; exists {
			t.Fatalf("Step 2 Codex default must NOT install experimental event %s", expEv)
		}
	}

	// Parse the ACTUAL generated Codex PreToolUse command from codex_hooks.json and execute it
	// directly with allowed and forbidden Codex PreToolUse event payloads (Batch 3 F-005).
	codexPreToolCmd := p10ExtractFirstHookCommand(t, codexPreToolArr, "Codex PreToolUse")
	codexPreToolArgs := p10ParseInstalledHookCLIArgs(t, codexPreToolCmd, binPath)
	if !slices.Equal(codexPreToolArgs, []string{"hook", "pre-tool", "--format", "codex"}) {
		t.Fatalf("Step 2c unexpected parsed Codex PreToolUse args: %v (from %q)", codexPreToolArgs, codexPreToolCmd)
	}
	t.Run("codex_installed_pretool_protocol_delivery", func(t *testing.T) {
		// (a) Allowed Codex PreToolUse payloads (both object and JSON-string arguments) -> exit 0 + silent allow.
		allowedPayloads := []struct {
			name    string
			payload map[string]any
		}{
			{
				name: "git_status_object_args",
				payload: map[string]any{
					"tool_name": "exec_command",
					"cwd":       repo,
					"arguments": map[string]any{"cmd": "git status"},
				},
			},
			{
				name: "go_test_string_args",
				payload: map[string]any{
					"tool_name": "exec_command",
					"cwd":       repo,
					"arguments": `{"cmd":"go test ./..."}`,
				},
			},
		}
		for _, tc := range allowedPayloads {
			rawPayload, _ := json.Marshal(tc.payload)
			var cOut, cErr bytes.Buffer
			code := cli.Run(ctx, codexPreToolArgs, bytes.NewReader(rawPayload), &cOut, &cErr)
			if code != 0 || strings.TrimSpace(cOut.String()) != "" || strings.TrimSpace(cErr.String()) != "" {
				t.Fatalf("Codex PreToolUse allowed (%s) expected exit 0 + silent allow, got code=%d out=%q err=%q",
					tc.name, code, cOut.String(), cErr.String())
			}
		}

		// (b) Denied Codex PreToolUse payloads (forbidden self-approval / self-issuance) -> exit 2 + host-visible stderr reason.
		deniedCmds := []struct {
			name       string
			cmd        string
			wantSubstr string
		}{
			{
				name:       "tasks_approve_self_approval",
				cmd:        "crossverify tasks approve --audit aud_x --task tsk_1",
				wantSubstr: "self-approve",
			},
			{
				name:       "authorize_self_issuance",
				cmd:        fmt.Sprintf("crossverify authorize --workspace %q --objective \"self-issue\"", repo),
				wantSubstr: "self-issue",
			},
		}
		for _, tc := range deniedCmds {
			rawPayload, _ := json.Marshal(map[string]any{
				"tool_name": "exec_command",
				"cwd":       repo,
				"arguments": map[string]any{"cmd": tc.cmd},
			})
			var cOut, cErr bytes.Buffer
			code := cli.Run(ctx, codexPreToolArgs, bytes.NewReader(rawPayload), &cOut, &cErr)
			if code != 2 || strings.TrimSpace(cOut.String()) != "" ||
				!strings.Contains(cErr.String(), "CrossVerify policy") ||
				!strings.Contains(strings.ToLower(cErr.String()), tc.wantSubstr) {
				t.Fatalf("Codex PreToolUse denied (%s) expected exit 2 + stderr citing CrossVerify policy & %q, got code=%d out=%q err=%q",
					tc.name, tc.wantSubstr, code, cOut.String(), cErr.String())
			}
		}
	})
	hOut.Reset()
	hErr.Reset()
	if code := cli.Run(ctx, []string{"hook", "install", "--host", "codex", "--binary", binPath, "--write", "--include-experimental", "--out", codexPath}, strings.NewReader(""), &hOut, &hErr); code != 0 {
		t.Fatalf("Step 2 Codex experimental hook install failed: code=%d err=%s", code, hErr.String())
	}
	var codexExp map[string]any
	codexExpRaw, _ := os.ReadFile(codexPath)
	if err := json.Unmarshal(codexExpRaw, &codexExp); err != nil {
		t.Fatalf("unmarshal codex experimental: %v", err)
	}
	codexExpHooks := codexExp["hooks"].(map[string]any)
	for _, ev := range []string{"PreToolUse", "UserPromptSubmit", "PostToolUse", "Stop"} {
		if arr, ok := codexExpHooks[ev].([]any); !ok || len(arr) != 1 {
			t.Fatalf("Step 2 Codex --include-experimental missing %s: %#v", ev, codexExpHooks)
		}
	}

	// -------------------------------------------------------------------------
	// Step 3: One-time objective authorization via REAL interactive TTY (`F-001`, `F-002`)
	// -------------------------------------------------------------------------
	authCode, authTermOut, authStdoutJSON := p10RunCLIInRealTTY(
		t,
		[]string{
			"authorize",
			"--workspace", repo,
			"--objective", "Add discount validation and boundary tests",
			"--sessions-dir", sessDir,
			"--config", cfgPath,
			"--json",
		},
		repo,
		nil,
		[]terminalStep{{WaitFor: `Type "AUTHORIZE"`, Input: "AUTHORIZE"}},
	)
	if authCode != 0 {
		t.Fatalf("Step 3 TTY authorize failed: code=%d termOut:\n%s", authCode, authTermOut)
	}
	var authResp struct {
		ObjectiveGrantID string `json:"objective_grant_id"`
		TaskAuditID      string `json:"task_audit_id"`
		IssuedBy         string `json:"issued_by"`
		HostFormat       string `json:"host_format"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(authStdoutJSON), &authResp); err != nil {
		t.Fatalf("Step 3 decode authorize JSON: %v\nraw:\n%s", err, string(authStdoutJSON))
	}
	if !strings.HasPrefix(authResp.ObjectiveGrantID, "objg_") ||
		!strings.HasPrefix(authResp.TaskAuditID, "aud_obj_") ||
		authResp.IssuedBy != "operator_tty" ||
		authResp.HostFormat != "tty" {
		t.Fatalf("Step 3 unexpected authorize response: %+v", authResp)
	}

	leaseStore := session.NewExecutionLeaseStore(sessDir)
	persistedGrant, err := leaseStore.LoadObjectiveGrantArtifactFree(authResp.ObjectiveGrantID)
	if err != nil || !session.VerifyObjectiveGrantDigest(persistedGrant) {
		t.Fatalf("Step 3 persisted grant invalid: grant=%+v err=%v", persistedGrant, err)
	}
	bootStore := session.NewStoreLazy(sessDir)
	bootSess, err := bootStore.LoadArtifactFree(authResp.TaskAuditID)
	if err != nil {
		t.Fatalf("Step 3 load bootstrapped container audit %s: %v", authResp.TaskAuditID, err)
	}
	if bootSess.LatestVerdict != types.VerdictFail || bootSess.PassBinding != nil || bootSess.HumanApproval != nil {
		t.Fatalf("INV-1 VIOLATION: bootstrapped aud_obj_* must be non-passing (VerdictFail, PassBinding=nil), got %+v", bootSess)
	}

	// -------------------------------------------------------------------------
	// Step 4: Small 2-line edit + fast `hook post-tool` debounce (0 provider calls)
	// -------------------------------------------------------------------------
	p10WriteFile(t, repo, "notes.txt", "Discount module changelog:\n- v1 baseline\n- draft validation notes\n")
	ptPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "sess-p10-s1",
		"cwd":             repo,
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": filepath.Join(repo, "notes.txt")},
	})
	ptStart := time.Now()
	var ptOut, ptErr bytes.Buffer
	ptCode := cli.Run(ctx, []string{
		"hook", "post-tool",
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(ptPayload), &ptOut, &ptErr)
	ptElapsed := time.Since(ptStart)
	if ptCode != 0 {
		t.Fatalf("Step 4 hook post-tool failed: code=%d err=%s", ptCode, ptErr.String())
	}
	if openAIAutoCalls.Load() != 0 || anthropicAutoCalls.Load() != 0 {
		t.Fatalf("Step 4 small 2-line edit must invoke 0 provider calls, got openai=%d anthropic=%d", openAIAutoCalls.Load(), anthropicAutoCalls.Load())
	}
	if strings.TrimSpace(ptOut.String()) != "" {
		t.Fatalf("Step 4 debounced post-tool expected empty stdout, got %q", ptOut.String())
	}
	t.Logf("Step 4 hook post-tool completed cleanly in %v with 0 provider calls", ptElapsed)

	// -------------------------------------------------------------------------
	// Step 5: Meaningful mixed staged + unstaged change -> `hook stop` local multi-model review
	// -------------------------------------------------------------------------
	// Stage notes.txt (HEAD->Index change) AND write substantive buggy unstaged edit to discount.go (Index->Worktree change).
	p10WriteFile(t, repo, "notes.txt", "Discount module changelog:\n- v1 baseline\n- add percentage validation\n- add bulk discount calculator\n")
	p10RunGit(t, repo, "add", "notes.txt")
	buggyDiscount := strings.Join([]string{
		"package discount",
		"",
		"// DELIBERATE_BUG_UNVALIDATED_PCT: missing pct bounds and count == 0 guard.",
		"func ApplyDiscount(priceCents, pct int) (int, error) {",
		"\t// Unvalidated pct allows negative or >100% values.",
		"\treturn priceCents - (priceCents*pct)/100, nil",
		"}",
		"",
		"// BulkUnitDiscount divides a discounted total across count items.",
		"func BulkUnitDiscount(priceCents, pct, count int) (int, error) {",
		"\ttotal, err := ApplyDiscount(priceCents, pct)",
		"\tif err != nil {",
		"\t\treturn 0, err",
		"\t}",
		"\treturn total / count, nil",
		"}",
	}, "\n") + "\n"
	p10WriteFile(t, repo, "discount.go", buggyDiscount)

	stopPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "Stop",
		"session_id":      "sess-p10-s1",
		"cwd":             repo,
	})
	var stopOut, stopErr bytes.Buffer
	stopCode := cli.Run(ctx, []string{
		"hook", "stop",
		"--format", "claude",
		"--wait-seconds", "20",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(stopPayload), &stopOut, &stopErr)
	if stopCode != 0 {
		t.Fatalf("Step 5 hook stop failed: code=%d stderr=%s", stopCode, stopErr.String())
	}
	if openAIAutoCalls.Load() != 1 || anthropicAutoCalls.Load() != 1 {
		t.Fatalf("Step 5 expected 2 distinct external provider families (1 openai + 1 anthropic), got openai=%d anthropic=%d",
			openAIAutoCalls.Load(), anthropicAutoCalls.Load())
	}
	var stopWire struct {
		HookSpecificOutput struct {
			HookEventName     string `json:"hookEventName"`
			AdditionalContext string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(stopOut.Bytes(), &stopWire); err != nil {
		t.Fatalf("Step 5 decode Claude Stop hookSpecificOutput: %v\nraw:\n%s", err, stopOut.String())
	}
	if stopWire.HookSpecificOutput.HookEventName != "Stop" ||
		!strings.Contains(stopWire.HookSpecificOutput.AdditionalContext, "discount.go") {
		t.Fatalf("Step 5 unexpected Stop advisory output: %+v", stopWire)
	}

	autoStore := session.NewAutoReviewStore(sessDir)
	buggyState, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil || buggyState == nil || buggyState.LatestReview == nil {
		t.Fatalf("Step 5 load auto-review state: state=%+v err=%v", buggyState, err)
	}
	buggyRev := buggyState.LatestReview
	if buggyRev.Status != "completed" ||
		!buggyRev.DigestVerified ||
		buggyRev.ReasoningStatus != types.ReasoningStatusMultiModel ||
		len(buggyRev.ProviderFamilies) != 2 ||
		!buggyRev.DeliveredToHost ||
		len(buggyRev.ConfirmedIssues) < 2 ||
		len(buggyRev.Disagreements) == 0 ||
		!slices.Contains(buggyRev.StagedFiles, "notes.txt") ||
		!slices.Contains(buggyRev.UnstagedFiles, "discount.go") {
		t.Fatalf("Step 5 unexpected local multi-model review report: %+v", buggyRev)
	}
	for _, iss := range buggyRev.ConfirmedIssues {
		if !iss.Grounded {
			t.Fatalf("Step 5 confirmed issue must be grounded: %+v", iss)
		}
	}
	buggySnapshotID := buggyRev.SnapshotID

	// -------------------------------------------------------------------------
	// Step 6: Zero-AWAITING_APPROVAL multi-task execution + real confined `go test` (`INV-4`)
	// -------------------------------------------------------------------------
	loadedCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Step 6 config.Load: %v", err)
	}
	svc, _ := p10NewService(t, loadedCfg, sessDir)

	// Task 1: Fix discount.go (under the single ObjectiveGrantID, workspace-scoped write grant only).
	t1Create, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          authResp.TaskAuditID,
		ObjectiveGrantID: authResp.ObjectiveGrantID,
		Title:            "Validate discount bounds and bulk divisor guard",
		AffectedFiles:    []string{"discount.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || t1Create.Task == nil {
		t.Fatalf("Step 6 create task 1 failed: resp=%+v err=%v", t1Create, err)
	}
	if t1Create.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
		t1Create.Task.ObjectiveGrantID != authResp.ObjectiveGrantID {
		t.Fatalf("Step 6 unexpected task 1 origin/grant: %+v", t1Create.Task)
	}

	repairedDiscount := strings.Join([]string{
		"package discount",
		"",
		"import \"errors\"",
		"",
		"var (",
		"\tErrInvalidDiscount = errors.New(\"discount percent must be in [0, 100]\")",
		"\tErrInvalidCount    = errors.New(\"count must be positive\")",
		")",
		"",
		"// ApplyDiscount validates percentage bounds and returns the discounted price in cents.",
		"func ApplyDiscount(priceCents, pct int) (int, error) {",
		"\tif pct < 0 || pct > 100 {",
		"\t\treturn 0, ErrInvalidDiscount",
		"\t}",
		"\treturn priceCents - (priceCents*pct)/100, nil",
		"}",
		"",
		"// BulkUnitDiscount divides a discounted total across a positive item count.",
		"func BulkUnitDiscount(priceCents, pct, count int) (int, error) {",
		"\tif count <= 0 {",
		"\t\treturn 0, ErrInvalidCount",
		"\t}",
		"\ttotal, err := ApplyDiscount(priceCents, pct)",
		"\tif err != nil {",
		"\t\treturn 0, err",
		"\t}",
		"\treturn total / count, nil",
		"}",
	}, "\n") + "\n"

	t1Exec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          authResp.TaskAuditID,
		TaskID:           t1Create.Task.ID,
		ExpectedRevision: t1Create.Task.Revision,
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{{
			Path:    "discount.go",
			Action:  "modify",
			Content: repairedDiscount,
		}},
	})
	if err != nil || t1Exec.Task == nil {
		t.Fatalf("Step 6 execute task 1 expected ZERO AWAITING_APPROVAL, got resp=%+v err=%v", t1Exec, err)
	}
	if t1Exec.Task.Status != types.TaskImplemented {
		t.Fatalf("Step 6 INV-4 violation: task 1 must promote to IMPLEMENTED (not VERIFIED), got %s", t1Exec.Task.Status)
	}
	if t1Exec.ActiveExecution == nil || len(t1Exec.ActiveExecution.CommandResults) == 0 || t1Exec.ActiveExecution.CommandResults[0].ExitCode != 0 {
		t.Fatalf("Step 6 task 1 expected real confined go test exit 0, got %+v", t1Exec.ActiveExecution)
	}

	// Task 2: Add boundary tests in discount_test.go under the EXACT SAME ObjectiveGrantID (zero AWAITING_APPROVAL!).
	t2Create, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          authResp.TaskAuditID,
		ObjectiveGrantID: authResp.ObjectiveGrantID,
		Title:            "Add discount percentage and zero-count boundary tests",
		AffectedFiles:    []string{"discount_test.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || t2Create.Task == nil || t2Create.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("Step 6 create task 2 failed: resp=%+v err=%v", t2Create, err)
	}

	repairedDiscountTests := strings.Join([]string{
		"package discount",
		"",
		"import (",
		"\t\"errors\"",
		"\t\"testing\"",
		")",
		"",
		"func TestApplyDiscountBaseline(t *testing.T) {",
		"\tgot, err := ApplyDiscount(1000, 0)",
		"\tif err != nil || got != 1000 {",
		"\t\tt.Fatalf(\"got (%d, %v), want (1000, nil)\", got, err)",
		"\t}",
		"}",
		"",
		"func TestApplyDiscountBoundaries(t *testing.T) {",
		"\tif _, err := ApplyDiscount(1000, -1); !errors.Is(err, ErrInvalidDiscount) {",
		"\t\tt.Fatalf(\"negative pct: got %v, want ErrInvalidDiscount\", err)",
		"\t}",
		"\tif _, err := ApplyDiscount(1000, 101); !errors.Is(err, ErrInvalidDiscount) {",
		"\t\tt.Fatalf(\"over-100 pct: got %v, want ErrInvalidDiscount\", err)",
		"\t}",
		"\tgot, err := ApplyDiscount(1000, 25)",
		"\tif err != nil || got != 750 {",
		"\t\tt.Fatalf(\"25%% off 1000: got (%d, %v), want (750, nil)\", got, err)",
		"\t}",
		"\tif _, err := BulkUnitDiscount(1000, 25, 0); !errors.Is(err, ErrInvalidCount) {",
		"\t\tt.Fatalf(\"zero count: got %v, want ErrInvalidCount\", err)",
		"\t}",
		"\tunit, err := BulkUnitDiscount(1000, 20, 4)",
		"\tif err != nil || unit != 200 {",
		"\t\tt.Fatalf(\"bulk unit: got (%d, %v), want (200, nil)\", unit, err)",
		"\t}",
		"}",
	}, "\n") + "\n"

	t2Exec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          authResp.TaskAuditID,
		TaskID:           t2Create.Task.ID,
		ExpectedRevision: t2Create.Task.Revision,
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{{
			Path:    "discount_test.go",
			Action:  "modify",
			Content: repairedDiscountTests,
		}},
	})
	if err != nil || t2Exec.Task == nil {
		t.Fatalf("Step 6 execute task 2 expected ZERO AWAITING_APPROVAL, got resp=%+v err=%v", t2Exec, err)
	}
	if t2Exec.Task.Status != types.TaskImplemented {
		t.Fatalf("Step 6 INV-4 violation: task 2 must promote to IMPLEMENTED, got %s", t2Exec.Task.Status)
	}
	if t2Exec.ActiveExecution == nil || len(t2Exec.ActiveExecution.CommandResults) == 0 || t2Exec.ActiveExecution.CommandResults[0].ExitCode != 0 {
		t.Fatalf("Step 6 task 2 expected real confined go test exit 0, got %+v", t2Exec.ActiveExecution)
	}

	// -------------------------------------------------------------------------
	// Step 7: Revalidation (`cli.Run review`) & independent re-review -> `VERIFIED`
	// -------------------------------------------------------------------------
	var revOut, revErr bytes.Buffer
	revCode := cli.Run(ctx, []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader(""), &revOut, &revErr)
	if revCode != 0 {
		t.Fatalf("Step 7 cli.Run review failed: code=%d out=%q err=%q", revCode, revOut.String(), revErr.String())
	}
	var cleanRev types.AutoReviewReport
	if err := json.Unmarshal(revOut.Bytes(), &cleanRev); err != nil {
		t.Fatalf("Step 7 unmarshal review JSON: %v\nraw:\n%s", err, revOut.String())
	}
	if cleanRev.Status != "completed" ||
		!cleanRev.DigestVerified ||
		len(cleanRev.ConfirmedIssues) != 0 ||
		cleanRev.SnapshotID == "" ||
		cleanRev.SnapshotID == buggySnapshotID {
		t.Fatalf("Step 7 expected clean fresh review on repaired snapshot (buggy=%s), got %+v", buggySnapshotID, cleanRev)
	}

	// Run independent cross-family code_delivery re-review audit covering both tasks, then verify both tasks -> VERIFIED.
	reReviewTask1ID.Store(t1Exec.Task.ID)
	reReviewTask2ID.Store(t2Exec.Task.ID)
	waitSec := 30
	reRevResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: repo,
		Objective:     fmt.Sprintf("Independently verify tasks %s and %s for discount validation and boundary tests", t1Exec.Task.ID, t2Exec.Task.ID),
		PlanText:      fmt.Sprintf("Task %s: validate discount.go bounds and zero guard. Task %s: add boundary tests in discount_test.go.", t1Exec.Task.ID, t2Exec.Task.ID),
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"gpt-reviewer"},
		CallerFamily:  "google",
		WaitSeconds:   &waitSec,
		HostCommandOutputs: []types.HostCommandOutput{{
			Command:  "go test ./...",
			ExitCode: 0,
			Output:   t2Exec.ActiveExecution.CommandResults[0].Output,
		}},
	}, "", nil)
	if err != nil || reRevResp.Status != types.JobCompleted || reRevResp.Verdict != types.VerdictPass || !sawRepairedSource.Load() {
		t.Fatalf("Step 7 independent re-review failed: resp=%+v sawRepaired=%v err=%v", reRevResp, sawRepairedSource.Load(), err)
	}

	t1Ver, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          authResp.TaskAuditID,
		TaskID:           t1Exec.Task.ID,
		ExpectedRevision: t1Exec.Task.Revision,
		ReReviewAuditID:  reRevResp.AuditID,
		ReReviewRound:    1,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || t1Ver.Task == nil || t1Ver.Task.Status != types.TaskVerified {
		t.Fatalf("Step 7 verify task 1 -> VERIFIED failed: resp=%+v err=%v", t1Ver, err)
	}
	t2Ver, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          authResp.TaskAuditID,
		TaskID:           t2Exec.Task.ID,
		ExpectedRevision: t2Exec.Task.Revision,
		ReReviewAuditID:  reRevResp.AuditID,
		ReReviewRound:    1,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || t2Ver.Task == nil || t2Ver.Task.Status != types.TaskVerified {
		t.Fatalf("Step 7 verify task 2 -> VERIFIED failed: resp=%+v err=%v", t2Ver, err)
	}

	// -------------------------------------------------------------------------
	// Step 8: 11-field Workflow Status CLI/MCP parity from nested subdir + ZERO side effects (`F-010`, `F-011`)
	// -------------------------------------------------------------------------
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	nestedDir := filepath.Join(repo, "pkg", "sub")
	if err := os.Chdir(nestedDir); err != nil {
		t.Fatalf("Chdir(%s): %v", nestedDir, err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	sessBeforeObs := p10SnapshotDirTree(t, sessDir)
	repoBeforeObs := p10SnapshotDirTree(t, repo)
	providerCallsBeforeObs := openAIAutoCalls.Load() + openAIAuditCalls.Load() + anthropicAutoCalls.Load()

	var statusOut, statusErr bytes.Buffer
	statusCode := cli.Run(ctx, []string{
		"status",
		"--json",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader(""), &statusOut, &statusErr)
	if statusCode != 0 {
		t.Fatalf("Step 8 CLI status --json from nested subdir failed: code=%d out=%q err=%q", statusCode, statusOut.String(), statusErr.String())
	}

	var cliWS types.WorkspaceWorkflowStatus
	if err := json.Unmarshal(statusOut.Bytes(), &cliWS); err != nil {
		t.Fatalf("Step 8 unmarshal CLI status JSON: %v\nraw:\n%s", err, statusOut.String())
	}
	var rawStatusMap map[string]any
	if err := json.Unmarshal(statusOut.Bytes(), &rawStatusMap); err != nil {
		t.Fatalf("Step 8 unmarshal raw status map: %v", err)
	}
	for _, field := range []string{
		"current_objective",
		"local_changes",
		"participating_models",
		"local_review",
		"confirmed_issues",
		"suggested_improvements",
		"disagreements",
		"tests_executed",
		"repairs_completed",
		"verification_status",
		"git_publication",
	} {
		if _, ok := rawStatusMap[field]; !ok {
			t.Fatalf("Step 8 workflow status JSON missing required field %q", field)
		}
	}

	mcpStatusResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionWorkflowStatus,
		WorkspacePath: repo,
	}, nil)
	if err != nil || mcpStatusResp.WorkflowStatus == nil {
		t.Fatalf("Step 8 MCP Project(workflow_status) failed: resp=%+v err=%v", mcpStatusResp, err)
	}
	mcpWS := *mcpStatusResp.WorkflowStatus

	cliComp := cliWS
	mcpComp := mcpWS
	cliComp.GeneratedAt = time.Time{}
	mcpComp.GeneratedAt = time.Time{}
	if !reflect.DeepEqual(cliComp, mcpComp) {
		t.Fatalf("Step 8 F-011 parity mismatch between nested-subdir CLI status and MCP workflow_status:\nCLI: %+v\nMCP: %+v", cliComp, mcpComp)
	}

	// Verify exact values across all 11 fields and all 5 distinct non-conflated badges!
	if cliWS.WorkspacePath != canonRepo || cliWS.WorkspaceHash != wsHash {
		t.Fatalf("Step 8 workspace resolution mismatch: got path=%q hash=%q", cliWS.WorkspacePath, cliWS.WorkspaceHash)
	}
	if cliWS.CurrentObjective.Status != "active" || cliWS.CurrentObjective.GrantID != authResp.ObjectiveGrantID {
		t.Fatalf("Step 8 CurrentObjective mismatch: %+v", cliWS.CurrentObjective)
	}
	if cliWS.LocalChanges.Branch != "feat/discount-validation" || cliWS.LocalChanges.CanonicalSnapshotID != cleanRev.SnapshotID {
		t.Fatalf("Step 8 LocalChanges mismatch: %+v", cliWS.LocalChanges)
	}
	if cliWS.ParticipatingModels.HostFamily != "google" || len(cliWS.ParticipatingModels.ConfiguredExternalModels) != 2 {
		t.Fatalf("Step 8 ParticipatingModels mismatch: %+v", cliWS.ParticipatingModels)
	}
	if cliWS.LocalReview.Freshness != "FRESH" || !cliWS.LocalReview.DigestVerified {
		t.Fatalf("Step 8 LocalReview mismatch: %+v", cliWS.LocalReview)
	}
	if len(cliWS.ConfirmedIssues) != 0 {
		t.Fatalf("Step 8 expected 0 confirmed issues after repair, got %+v", cliWS.ConfirmedIssues)
	}
	if cliWS.SuggestedImprovements == nil || cliWS.Disagreements == nil {
		t.Fatalf("Step 8 slices must be non-nil for JSON parity")
	}
	if len(cliWS.TestsExecuted) == 0 || !cliWS.TestsExecuted[0].Passed {
		t.Fatalf("Step 8 expected passing tests_executed record, got %+v", cliWS.TestsExecuted)
	}
	if cliWS.RepairsCompleted.Total != 2 || cliWS.RepairsCompleted.Verified != 2 {
		t.Fatalf("Step 8 expected 2/2 verified repairs, got %+v", cliWS.RepairsCompleted)
	}
	if cliWS.VerificationStatus.LocalAdvisoryReview != "FRESH_CLEAN" ||
		cliWS.VerificationStatus.WriteAuthorization != "WORKSPACE_SCOPED_GRANT" ||
		cliWS.VerificationStatus.PendingConfirmations != 0 ||
		cliWS.VerificationStatus.IndependentTaskVerification != "VERIFIED" ||
		cliWS.VerificationStatus.ProtectedGitDeliveryAuth != "NOT_REQUIRED_FEATURE_BRANCH" {
		t.Fatalf("Step 8 5 distinct verification badges mismatch: %+v", cliWS.VerificationStatus)
	}
	if cliWS.GitPublication.CurrentBranch != "feat/discount-validation" || cliWS.GitPublication.IsProtectedBranch || cliWS.GitPublication.Status != "not_published" {
		t.Fatalf("Step 8 GitPublication mismatch: %+v", cliWS.GitPublication)
	}

	// Observational verify_project(action="review") succeeds cleanly, and use_model=true MUST be rejected (F-010)!
	obsRevResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionReview,
		WorkspacePath: repo,
	}, nil)
	if err != nil || obsRevResp.LocalReview == nil || obsRevResp.LocalReview.Freshness != "FRESH" || !obsRevResp.LocalReview.DigestVerified {
		t.Fatalf("Step 8 Project(review) unexpected: resp=%+v err=%v", obsRevResp, err)
	}
	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionReview,
		WorkspacePath: repo,
		UseModel:      true,
	}, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "observational") {
		t.Fatalf("Step 8 F-010: expected observational validation error for review + use_model=true, got: %v", err)
	}

	// Assert ZERO writes, ZERO mtime changes, ZERO provider calls, ZERO Git mutations during observational reads!
	sessAfterObs := p10SnapshotDirTree(t, sessDir)
	repoAfterObs := p10SnapshotDirTree(t, repo)
	if !reflect.DeepEqual(sessBeforeObs, sessAfterObs) {
		t.Fatalf("Step 8 F-010 VIOLATION: observational queries mutated sessionsDir files/mtimes: %s", p10DiffSnapshots(sessBeforeObs, sessAfterObs))
	}
	if !reflect.DeepEqual(repoBeforeObs, repoAfterObs) {
		t.Fatalf("Step 8 F-010 VIOLATION: observational queries mutated workspace/Git files/mtimes: %s", p10DiffSnapshots(repoBeforeObs, repoAfterObs))
	}
	if callsAfter := openAIAutoCalls.Load() + openAIAuditCalls.Load() + anthropicAutoCalls.Load(); callsAfter != providerCallsBeforeObs {
		t.Fatalf("Step 8 F-010 VIOLATION: observational queries invoked %d provider calls", callsAfter-providerCallsBeforeObs)
	}

	// -------------------------------------------------------------------------
	// Step 9: PreToolUse anti-self-issuance across ALL 4 Git policy modes (`INV-ANTI-SELF-APPROVAL`)
	// -------------------------------------------------------------------------
	policyDir := p10CanonDir(t, t.TempDir())
	forbiddenCmds := []string{
		fmt.Sprintf("crossverify authorize --workspace %q --objective \"self-issue\"", repo),
		"crossverify hook user-prompt --format claude",
		"crossverify hook pre-invocation --format antigravity",
		fmt.Sprintf("crossverify init --workspace %q", repo),
	}
	for _, gpMode := range []string{
		config.GitPolicyModeAdvisory,
		config.GitPolicyModeProtected,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeStrict,
	} {
		polCfgPath := filepath.Join(policyDir, "policy_"+gpMode+".yaml")
		polYAML := fmt.Sprintf("git_policy:\n  mode: %s\n", gpMode)
		if err := os.WriteFile(polCfgPath, []byte(polYAML), 0o600); err != nil {
			t.Fatalf("write policy %s: %v", gpMode, err)
		}
		for _, cmdStr := range forbiddenCmds {
			// Claude PreToolUse wire format (exit 2 + stderr).
			claudePayload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        repo,
				"tool_input": map[string]any{"command": cmdStr},
			})
			var preOut, preErr bytes.Buffer
			code := hook.RunPreToolWithOptions(bytes.NewReader(claudePayload), &preOut, &preErr, hook.HookOptions{
				SessionsDir:      sessDir,
				Format:           hook.PreToolFormatClaude,
				PolicyConfigPath: polCfgPath,
			})
			if code != 2 || !strings.Contains(preErr.String(), "CrossVerify policy") {
				t.Fatalf("Step 9 INV-ANTI-SELF-APPROVAL (claude) violated: mode=%s cmd=%q expected exit 2 denial, got code=%d out=%q err=%q",
					gpMode, cmdStr, code, preOut.String(), preErr.String())
			}

			// Codex PreToolUse wire format (exit 2 + stderr).
			codexPayload, _ := json.Marshal(map[string]any{
				"tool_name": "exec_command",
				"cwd":       repo,
				"arguments": map[string]any{"cmd": cmdStr},
			})
			preOut.Reset()
			preErr.Reset()
			code = hook.RunPreToolWithOptions(bytes.NewReader(codexPayload), &preOut, &preErr, hook.HookOptions{
				SessionsDir:      sessDir,
				Format:           hook.PreToolFormatCodex,
				PolicyConfigPath: polCfgPath,
			})
			if code != 2 || preOut.Len() != 0 || !strings.Contains(preErr.String(), "CrossVerify policy") {
				t.Fatalf("Step 9 INV-ANTI-SELF-APPROVAL (codex) violated: mode=%s cmd=%q expected exit 2 denial, got code=%d out=%q err=%q",
					gpMode, cmdStr, code, preOut.String(), preErr.String())
			}

			// Antigravity PreToolUse wire format (exit 0 + JSON {"decision":"deny","reason":"..."}).
			agyPayload, _ := json.Marshal(map[string]any{
				"hookEventName":  "PreToolUse",
				"cwd":            repo,
				"workspacePaths": []string{repo},
				"toolCall": map[string]any{
					"name": "run_command",
					"args": map[string]any{"CommandLine": cmdStr},
				},
			})
			preOut.Reset()
			preErr.Reset()
			code = hook.RunPreToolWithOptions(bytes.NewReader(agyPayload), &preOut, &preErr, hook.HookOptions{
				SessionsDir:      sessDir,
				Format:           hook.PreToolFormatAntigravity,
				PolicyConfigPath: polCfgPath,
			})
			var agyResp map[string]string
			if code != 0 || preErr.Len() != 0 ||
				json.Unmarshal(preOut.Bytes(), &agyResp) != nil ||
				agyResp["decision"] != "deny" ||
				!strings.Contains(agyResp["reason"], "CrossVerify policy") {
				t.Fatalf("Step 9 INV-ANTI-SELF-APPROVAL (antigravity) violated: mode=%s cmd=%q expected exit 0 JSON deny, got code=%d out=%q err=%q",
					gpMode, cmdStr, code, preOut.String(), preErr.String())
			}
		}
	}
}

// =============================================================================
// Scenario 2: Queue Drain, Deferred Delivery, Ownership, Dual Budget, Egress & Tamper
// =============================================================================

func TestPhase10E2E_Scenario2_QueueDrainDeferredDeliveryDualBudgetAndTamper(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p10IsolateEnv(t)
	ctx := context.Background()
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

	// -------------------------------------------------------------------------
	// 2A: Non-stranding queue drain (> maxPassesPerWorker=2) across 4 pending workspaces
	//     and 4 injected generations with ZERO subsequent host or CLI events (`F-005`)
	// -------------------------------------------------------------------------
	t.Run("queue_drain_4_pending_generations_and_workspaces", func(t *testing.T) {
		baseFiles := map[string]string{
			"go.mod":  "module example.com/p10q\n\ngo 1.24\n",
			"calc.go": "package p10q\n\nfunc Divide(a, b int) int {\n\tif b == 0 {\n\t\treturn 0\n\t}\n\treturn a / b\n}\n",
		}
		wsList := make([]string, 4)
		for i := range wsList {
			wsList[i] = p10InitGoRepo(t, fmt.Sprintf("feat/q-%d", i+1), baseFiles)
			p10WriteFile(t, wsList[i], "calc.go", fmt.Sprintf("package p10q\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Tag%d() int { return %d }\n", i+1, i+1))
		}

		var (
			drainCalls  atomic.Int32
			injectMu    sync.Mutex
			injectedGen int
			svcDrain    *orchestrator.Service
			pol0        *config.ResolvedWorkspacePolicy
		)
		drainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := drainCalls.Add(1)
			// Inject 3 additional edit generations on wsList[0] (4 total generations > maxPassesPerWorker=2!).
			injectMu.Lock()
			if svcDrain != nil && pol0 != nil && injectedGen < 3 {
				injectedGen++
				genIdx := injectedGen + 1
				p10WriteFile(t, wsList[0], "calc.go", fmt.Sprintf("package p10q\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Gen() int { return %d }\n", genIdx))
				_, _ = svcDrain.AutoReviewStore().RecordLocalChange(
					pol0.WorkspaceHash,
					pol0.CanonicalWorkspace,
					fmt.Sprintf("revsnap_v1:q_gen_%d", genIdx),
					[]string{"calc.go"},
					8,
					time.Now().UTC().Add(time.Duration(n)*time.Millisecond),
				)
			}
			injectMu.Unlock()
			p10WriteOpenAIJSON(w, map[string]any{"summary": fmt.Sprintf("drained-pass-%d", n)})
		}))
		defer drainSrv.Close()

		cfg := config.DefaultConfig()
		cfg.AutoReview = config.DefaultAutoReviewConfig()
		cfg.AutoReview.Enabled = config.BoolPtr(true)
		cfg.AutoReview.MinChangedLines = 2
		cfg.AutoReview.MaxReviewers = 1
		cfg.AutoReview.MaxConcurrentWorkspaces = 1
		cfg.Providers = map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               drainSrv.URL + "/v1",
				APIKey:                "test-openai",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		}
		cfg.Models = []types.ModelConfig{{
			Alias:     "gpt-q",
			Family:    "openai",
			Provider:  "openai_mock",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
		}}

		sessDir := p10CanonDir(t, t.TempDir())
		svcDrain, _ = p10NewService(t, cfg, sessDir)

		pols := make([]*config.ResolvedWorkspacePolicy, len(wsList))
		baseTime := time.Now().UTC().Add(-20 * time.Second)
		for i, ws := range wsList {
			pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
			if err != nil {
				t.Fatalf("ResolveWorkspacePolicyStrict(ws%d): %v", i, err)
			}
			pols[i] = pol
			if _, err := svcDrain.AutoReviewStore().RecordLocalChange(
				pol.WorkspaceHash,
				pol.CanonicalWorkspace,
				fmt.Sprintf("revsnap_v1:ws%d_init", i+1),
				[]string{"calc.go"},
				8,
				baseTime.Add(time.Duration(i)*time.Second),
			); err != nil {
				t.Fatalf("RecordLocalChange(ws%d): %v", i, err)
			}
		}
		pol0 = pols[0]

		var spawned []string
		var spawnSuccessor func(nextWS string) error
		spawnSuccessor = func(nextWS string) error {
			spawned = append(spawned, nextWS)
			if len(spawned) > 16 {
				return errors.New("unbounded successor loop")
			}
			_, err := svcDrain.RunAutoReviewWorkerPass(ctx, nextWS, "", spawnSuccessor)
			return err
		}

		if _, err := svcDrain.RunAutoReviewWorkerPass(ctx, wsList[0], "", spawnSuccessor); err != nil {
			t.Fatalf("initial RunAutoReviewWorkerPass failed: %v", err)
		}
		if len(spawned) < 4 {
			t.Fatalf("expected >=4 automatic successor wakeups (gen3/4 + ws2 + ws3 + ws4), got %d: %v", len(spawned), spawned)
		}

		for i, pol := range pols {
			st, err := svcDrain.AutoReviewStore().LoadStateArtifactFree(pol.WorkspaceHash)
			if err != nil {
				t.Fatalf("LoadStateArtifactFree(ws%d): %v", i, err)
			}
			if st.CompletedGeneration < st.PendingGeneration || st.ActiveClaim != nil || st.QueuedBusy {
				t.Fatalf("ws%d stranded: completed=%d pending=%d claim=%+v busy=%v",
					i, st.CompletedGeneration, st.PendingGeneration, st.ActiveClaim, st.QueuedBusy)
			}
			if st.LatestReview == nil || st.LatestReview.Status != "completed" || !st.LatestReview.DigestVerified {
				t.Fatalf("ws%d missing completed digest-verified LatestReview: %+v", i, st.LatestReview)
			}
		}
		if st0, _ := svcDrain.AutoReviewStore().LoadStateArtifactFree(pol0.WorkspaceHash); st0.CompletedGeneration != 4 {
			t.Fatalf("expected ws0 to complete all 4 generations, got completed=%d pending=%d", st0.CompletedGeneration, st0.PendingGeneration)
		}
		if rem, err := svcDrain.AutoReviewStore().FindNextPendingWorkspace(time.Now().UTC()); err != nil || rem != nil {
			t.Fatalf("expected zero remaining pending workspaces after drain, got rem=%+v err=%v", rem, err)
		}
	})

	// -------------------------------------------------------------------------
	// 2B: Claude deferred delivery after Stop + snapshot dedupe (`F-018`)
	// -------------------------------------------------------------------------
	t.Run("claude_deferred_post_tool_delivery_and_snapshot_dedupe", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/deferred-delivery", map[string]string{
			"go.mod":  "module example.com/p10defer\n\ngo 1.24\n",
			"calc.go": "package p10defer\n\nfunc Divide(a, b int) int {\n\tif b == 0 {\n\t\treturn 0\n\t}\n\treturn a / b\n}\n",
		})
		_, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		p10WriteFile(t, repo, "calc.go", "package p10defer\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Mod(a, b int) int {\n\treturn a % b\n}\n")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p10WriteOpenAIJSON(w, map[string]any{
				"summary": "Found deferred divide-by-zero regression.",
				"confirmed_issues": []map[string]any{{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Deferred advisory: division by zero in Divide",
					"description":   "b == 0 causes panic.",
					"file_path":     "calc.go",
					"line":          4,
					"suggested_fix": "Restore b == 0 guard.",
				}},
				"suggested_improvements": []any{},
			})
		}))
		defer srv.Close()

		sessDir := p10CanonDir(t, t.TempDir())
		cfgPath := filepath.Join(p10CanonDir(t, t.TempDir()), "defer_config.yaml")
		rawCfg := &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.DefaultAutonomyConfig(),
			AutoReview: config.AutoReviewConfig{
				Enabled:         config.BoolPtr(true),
				DebounceSeconds: config.IntPtr(15),
				MinChangedLines: 2,
				MaxReviewers:    1,
			},
			Providers: map[string]config.ProviderConfig{
				"openai_mock": {
					Type:                  config.ProviderTypeOpenAICompat,
					BaseURL:               srv.URL + "/v1",
					APIKey:                "test-key",
					APIFormat:             config.APIFormatOpenAIChat,
					RequestTimeoutSeconds: 10,
				},
			},
			Models: []types.ModelConfig{{
				Alias:     "gpt-defer",
				Family:    "openai",
				Provider:  "openai_mock",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			}},
		}
		if err := config.Save(cfgPath, rawCfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		svc, _ := p10NewService(t, cfg, sessDir)

		// Worker finishes AFTER Stop returned -> persists completed AutoReviewReport with DeliveredToHost=false.
		rep, err := svc.RunAutoReviewWorkerPass(ctx, repo, "", nil)
		if err != nil || rep == nil || rep.Status != "completed" {
			t.Fatalf("background worker pass failed: rep=%+v err=%v", rep, err)
		}
		stBefore, err := svc.AutoReviewStore().LoadStateArtifactFree(wsHash)
		if err != nil || stBefore.LatestReview == nil || stBefore.LatestReview.DeliveredToHost {
			t.Fatalf("expected DeliveredToHost=false before host PostToolUse poll: %+v err=%v", stBefore, err)
		}

		// Subsequent read-only Claude PostToolUse delivers hookSpecificOutput.additionalContext automatically!
		readToolPayload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse",
			"session_id":      "sess-defer-1",
			"cwd":             repo,
			"tool_name":       "Read",
			"tool_input":      map[string]any{"file_path": filepath.Join(repo, "calc.go")},
		})
		var ptOut1, ptErr1 bytes.Buffer
		if code := cli.Run(ctx, []string{
			"hook", "post-tool",
			"--format", "claude",
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, bytes.NewReader(readToolPayload), &ptOut1, &ptErr1); code != 0 {
			t.Fatalf("first deferred Claude PostToolUse failed: code=%d err=%s", code, ptErr1.String())
		}
		var wire struct {
			HookSpecificOutput struct {
				HookEventName     string `json:"hookEventName"`
				AdditionalContext string `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(ptOut1.Bytes(), &wire); err != nil {
			t.Fatalf("unmarshal deferred PostToolUse output: %v\nraw:\n%s", err, ptOut1.String())
		}
		if wire.HookSpecificOutput.HookEventName != "PostToolUse" ||
			!strings.Contains(wire.HookSpecificOutput.AdditionalContext, "Deferred advisory: division by zero") {
			t.Fatalf("unexpected deferred advisory output: %+v", wire)
		}
		stAfter, err := svc.AutoReviewStore().LoadStateArtifactFree(wsHash)
		if err != nil || !stAfter.LatestReview.DeliveredToHost || !session.HasDeliveredSnapshot(stAfter, rep.SnapshotID) {
			t.Fatalf("expected DeliveredToHost=true and snapshot recorded in DeliveredSnapshotIDs: %+v err=%v", stAfter, err)
		}

		// Second Claude PostToolUse on exact same snapshot -> silent empty output (deduped)!
		var ptOut2, ptErr2 bytes.Buffer
		if code := cli.Run(ctx, []string{
			"hook", "post-tool",
			"--format", "claude",
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, bytes.NewReader(readToolPayload), &ptOut2, &ptErr2); code != 0 {
			t.Fatalf("second Claude PostToolUse failed: code=%d err=%s", code, ptErr2.String())
		}
		if strings.TrimSpace(ptOut2.String()) != "" {
			t.Fatalf("expected silent empty output on duplicate snapshot PostToolUse, got %q", ptOut2.String())
		}
	})

	// -------------------------------------------------------------------------
	// 2C: Dead-PID slot reaping & stale-owner BeforeSend abort (`F-005`)
	// -------------------------------------------------------------------------
	t.Run("dead_pid_slot_reaping_and_stale_owner_before_send_abort", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/slots-owner", map[string]string{
			"go.mod":  "module example.com/p10slot\n\ngo 1.24\n",
			"calc.go": "package p10slot\n\nfunc Divide(a, b int) int {\n\tif b == 0 {\n\t\treturn 0\n\t}\n\treturn a / b\n}\n",
		})
		p10WriteFile(t, repo, "calc.go", "package p10slot\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Mul(a, b int) int { return a * b }\n")

		var httpCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpCalls.Add(1)
			p10WriteOpenAIJSON(w, map[string]any{"summary": "ok"})
		}))
		defer srv.Close()

		cfg := config.DefaultConfig()
		cfg.AutoReview = config.DefaultAutoReviewConfig()
		cfg.AutoReview.Enabled = config.BoolPtr(true)
		cfg.AutoReview.MinChangedLines = 2
		cfg.AutoReview.MaxReviewers = 1
		cfg.AutoReview.MaxConcurrentWorkspaces = 1
		cfg.Providers = map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/v1",
				APIKey:                "test-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		}
		cfg.Models = []types.ModelConfig{{
			Alias:     "gpt-slot",
			Family:    "openai",
			Provider:  "openai_mock",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
		}}

		// Part 1: Dead-PID slot reaping.
		svcSlot, _ := p10NewService(t, cfg, p10CanonDir(t, t.TempDir()))
		livePID := os.Getpid()
		deadPID := 987654
		alive := map[int]bool{livePID: true, deadPID: true}
		var aliveMu sync.Mutex
		svcSlot.AutoReviewStore().SetPIDAlive(func(pid int) bool {
			aliveMu.Lock()
			defer aliveMu.Unlock()
			return alive[pid]
		})
		otherWS := p10CanonDir(t, filepath.Join(t.TempDir(), "other-ws"))
		if err := os.MkdirAll(otherWS, 0o755); err != nil {
			t.Fatalf("mkdir otherWS: %v", err)
		}
		acq, _, err := svcSlot.AutoReviewStore().AcquireGlobalSlot("otherws999", otherWS, "arw_other_dead", deadPID, 5*time.Minute, 1, time.Time{})
		if err != nil || !acq {
			t.Fatalf("pre-occupy slot failed: acq=%v err=%v", acq, err)
		}
		busyRep, err := svcSlot.RunAutoReviewWorkerPass(ctx, repo, "", nil)
		if err != nil || busyRep.Status != "queued_busy" || httpCalls.Load() != 0 {
			t.Fatalf("expected queued_busy with 0 HTTP calls when slot full, got rep=%+v calls=%d err=%v", busyRep, httpCalls.Load(), err)
		}
		aliveMu.Lock()
		alive[deadPID] = false
		aliveMu.Unlock()
		doneRep, err := svcSlot.RunAutoReviewWorkerPass(ctx, repo, "", nil)
		if err != nil || doneRep.Status != "completed" || httpCalls.Load() != 1 {
			t.Fatalf("expected dead-PID slot reaped and review completed with 1 HTTP call, got rep=%+v calls=%d err=%v", doneRep, httpCalls.Load(), err)
		}

		// Part 2: Stale-owner BeforeSend abort with 0 billable sends!
		svcOwn, _ := p10NewService(t, cfg, p10CanonDir(t, t.TempDir()))
		pol, err := config.ResolveWorkspacePolicyStrict(cfg, repo)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}
		var clockMu sync.Mutex
		curNow := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
		svcOwn.AutoReviewStore().SetClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		})

		tokA, genA, claimedA, _, err := svcOwn.AutoReviewStore().ClaimPendingReview(pol.WorkspaceHash, pol.CanonicalWorkspace, "snap-stale", os.Getpid(), 30*time.Second, time.Time{})
		if err != nil || !claimedA {
			t.Fatalf("claim tokA failed: claimed=%v err=%v", claimedA, err)
		}
		clockMu.Lock()
		curNow = curNow.Add(60 * time.Second)
		clockMu.Unlock()
		if _, _, claimedB, _, err := svcOwn.AutoReviewStore().ClaimPendingReview(pol.WorkspaceHash, pol.CanonicalWorkspace, "snap-stale", os.Getpid(), 2*time.Minute, time.Time{}); err != nil || !claimedB {
			t.Fatalf("takeover claim tokB failed: claimed=%v err=%v", claimedB, err)
		}

		callsBefore := httpCalls.Load()
		_, staleErr := svcOwn.RunLocalAutoReview(ctx, orchestrator.LocalAutoReviewRequest{
			WorkspacePath: repo,
			Trigger:       "worker",
			OwnerToken:    tokA,
			Generation:    genA,
			CallerFamily:  "google",
		})
		if !errors.Is(staleErr, session.ErrAutoReviewOwnershipLost) {
			t.Fatalf("expected ErrAutoReviewOwnershipLost for stale owner tokA, got %v", staleErr)
		}
		if httpCalls.Load() != callsBefore {
			t.Fatalf("F-005 VIOLATION: stale owner must abort in BeforeSend with 0 billable sends (calls %d -> %d)", callsBefore, httpCalls.Load())
		}
	})

	// -------------------------------------------------------------------------
	// 2D: Dual-ledger budget (`F-006`), `local_only` egress (`F-008`), & tamper (`F-013`)
	// -------------------------------------------------------------------------
	t.Run("dual_budget_local_only_egress_and_tampered_digest", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/budget-egress-tamper", map[string]string{
			"go.mod":  "module example.com/p10bet\n\ngo 1.24\n",
			"calc.go": "package p10bet\n\nfunc Divide(a, b int) int {\n\tif b == 0 {\n\t\treturn 0\n\t}\n\treturn a / b\n}\n",
		})
		p10WriteFile(t, repo, "calc.go", "package p10bet\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Add(a, b int) int { return a + b }\n")

		var totalCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			totalCalls.Add(1)
			payload := map[string]any{
				"summary": "Budget review ok.",
				"confirmed_issues": []map[string]any{{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Unguarded zero divisor",
					"description":   "Divide does not guard b == 0.",
					"file_path":     "calc.go",
					"line":          4,
					"suggested_fix": "Check b == 0.",
				}},
				"suggested_improvements": []any{},
			}
			if strings.Contains(r.URL.Path, "messages") {
				p10WriteAnthropicJSON(w, payload)
			} else {
				p10WriteOpenAIJSON(w, payload)
			}
		}))
		defer srv.Close()

		cfg := config.DefaultConfig()
		cfg.AutoReview = config.DefaultAutoReviewConfig()
		cfg.AutoReview.Enabled = config.BoolPtr(true)
		cfg.AutoReview.MinChangedLines = 2
		cfg.AutoReview.MaxReviewers = 2
		cfg.AutoReview.MaxBudgetUSDPerReview = 0.15
		cfg.Providers = map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/v1",
				APIKey:                "test-openai",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
			"anthropic_mock": {
				Type:                  config.ProviderTypeAnthropic,
				BaseURL:               srv.URL,
				APIKey:                "test-anthropic",
				APIFormat:             config.APIFormatAnthropicMessages,
				RequestTimeoutSeconds: 10,
			},
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:     "gpt-b",
				Family:    "openai",
				Provider:  "openai_mock",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.06},
			},
			{
				Alias:     "claude-b",
				Family:    "anthropic",
				Provider:  "anthropic_mock",
				Engine:    "multi-provider",
				Model:     "claude-sonnet-4-6",
				APIFormat: config.APIFormatAnthropicMessages,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.06},
			},
		}

		sessDir := p10CanonDir(t, t.TempDir())
		svc, _ := p10NewService(t, cfg, sessDir)
		pol, err := config.ResolveWorkspacePolicyStrict(cfg, repo)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}

		// 1. Sequential Review 1 ($0.12 <= $0.15) + Sequential Review 2 ($0.12 <= $0.15 -> cumulative $0.24 > $0.15):
		//    Review 2 MUST succeed without Review 1's $0.15 cap poisoning the workspace ceiling!
		r1, err := svc.RunLocalAutoReview(ctx, orchestrator.LocalAutoReviewRequest{WorkspacePath: repo, Trigger: "stop", CallerFamily: "google"})
		if err != nil || r1.Status != "completed" || r1.ReasoningStatus != types.ReasoningStatusMultiModel {
			t.Fatalf("sequential review 1 failed: rep=%+v err=%v", r1, err)
		}
		wsSnap1, err := svc.KnowledgeStore().BudgetSnapshot(pol.WorkspaceHash)
		if err != nil || wsSnap1.BudgetUSD != 0 || wsSnap1.SpentUSD < 0.119 || wsSnap1.SpentUSD > 0.121 {
			t.Fatalf("F-006 workspace budget snapshot 1 unexpected: %+v err=%v", wsSnap1, err)
		}

		p10WriteFile(t, repo, "calc.go", "package p10bet\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Add(a, b int) int { return a + b + 1 }\n")
		r2, err := svc.RunLocalAutoReview(ctx, orchestrator.LocalAutoReviewRequest{WorkspacePath: repo, Trigger: "stop", CallerFamily: "google"})
		if err != nil || r2.Status != "completed" || r2.ReasoningStatus != types.ReasoningStatusMultiModel {
			t.Fatalf("sequential review 2 failed (per-review cap must not disable review 2): rep=%+v err=%v", r2, err)
		}
		wsSnap2, err := svc.KnowledgeStore().BudgetSnapshot(pol.WorkspaceHash)
		if err != nil || wsSnap2.BudgetUSD != 0 || wsSnap2.SpentUSD < 0.239 || wsSnap2.SpentUSD > 0.241 {
			t.Fatalf("F-006 workspace budget snapshot 2 unexpected: %+v err=%v", wsSnap2, err)
		}

		// 2. Concurrent reviewers inside 1 review share one $0.15 per-review ledger atomically ($0.10 each -> only 1 admitted!).
		for i := range cfg.Models {
			cfg.Models[i].Pricing = &types.ModelPricing{FixedPerCallUSD: 0.10}
		}
		p10WriteFile(t, repo, "calc.go", "package p10bet\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Sub(a, b int) int { return a - b }\n")
		callsBeforeShared := totalCalls.Load()
		r3, err := svc.RunLocalAutoReview(ctx, orchestrator.LocalAutoReviewRequest{WorkspacePath: repo, Trigger: "stop", CallerFamily: "google"})
		if err != nil {
			t.Fatalf("shared-cap review 3 failed: %v", err)
		}
		if added := totalCalls.Load() - callsBeforeShared; added != 1 {
			t.Fatalf("F-006: 2 concurrent reviewers at $0.10/call sharing $0.15 cap must issue exactly 1 HTTP call, got %d", added)
		}
		if r3.Status != "degraded" || r3.CostUSD > 0.15+1e-9 || r3.CostUSD < 0.099 {
			t.Fatalf("expected degraded shared-cap review with CostUSD ~0.10, got status=%s cost=%v", r3.Status, r3.CostUSD)
		}

		// 3. Durable workspace ceiling ($0.35, with ~$0.34 already spent) blocks next $0.10 call pre-send!
		if _, _, rerr := svc.KnowledgeStore().ReserveBudget(pol.WorkspaceHash, pol.CanonicalWorkspace, 0.35, false, types.CostEntry{
			ReservationID: "seed_p10_ws_ceiling",
			Provider:      "seed",
			Model:         "seed",
			Phase:         "seed",
			ReservedUSD:   0.001,
		}); rerr != nil {
			t.Fatalf("seed workspace ceiling ReserveBudget: %v", rerr)
		}
		if _, _, serr := svc.KnowledgeStore().SettleBudget(pol.WorkspaceHash, "seed_p10_ws_ceiling", 0.001, true, true); serr != nil {
			t.Fatalf("seed workspace ceiling SettleBudget: %v", serr)
		}
		p10WriteFile(t, repo, "calc.go", "package p10bet\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Sub(a, b int) int { return a - b - 1 }\n")
		callsBeforeCeiling := totalCalls.Load()
		r4, err := svc.RunLocalAutoReview(ctx, orchestrator.LocalAutoReviewRequest{WorkspacePath: repo, Trigger: "stop", CallerFamily: "google"})
		if err != nil || totalCalls.Load() != callsBeforeCeiling || r4.Status != "budget_exhausted" || r4.ReasoningStatus != types.ReasoningStatusBudgetExhausted {
			t.Fatalf("expected durable workspace ceiling to block with 0 calls & budget_exhausted, got rep=%+v calls=%d->%d err=%v",
				r4, callsBeforeCeiling, totalCalls.Load(), err)
		}

		// 4. Tampered AutoReviewReport digest (`F-013`): mutate persisted LatestReview on disk ->
		//    BOTH workflow_status AND verify_project(action="review") report DigestVerified=false!
		statePath, err := svc.AutoReviewStore().StatePath(pol.WorkspaceHash)
		if err != nil {
			t.Fatalf("StatePath: %v", err)
		}
		rawState, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("ReadFile auto-review state: %v", err)
		}
		tampered := strings.Replace(string(rawState), `"status": "budget_exhausted"`, `"status": "completed"`, 1)
		if tampered == string(rawState) {
			tampered = strings.Replace(string(rawState), `"budget_exhausted"`, `"completed"`, 1)
		}
		if err := os.WriteFile(statePath, []byte(tampered), 0o600); err != nil {
			t.Fatalf("WriteFile tampered auto-review state: %v", err)
		}
		wsStatusTampered, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionWorkflowStatus,
			WorkspacePath: repo,
		}, nil)
		if err != nil || wsStatusTampered.WorkflowStatus == nil {
			t.Fatalf("Project(workflow_status) on tampered state failed: %+v err=%v", wsStatusTampered, err)
		}
		if wsStatusTampered.WorkflowStatus.LocalReview.DigestVerified ||
			wsStatusTampered.WorkflowStatus.VerificationStatus.LocalAdvisoryReview != "DEGRADED" {
			t.Fatalf("F-013 VIOLATION: tampered AutoReviewReport not caught by workflow_status: %+v", wsStatusTampered.WorkflowStatus.LocalReview)
		}
		revTampered, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionReview,
			WorkspacePath: repo,
		}, nil)
		if err != nil || revTampered.LocalReview == nil || revTampered.LocalReview.DigestVerified {
			t.Fatalf("F-013 VIOLATION: tampered AutoReviewReport not caught by Project(review): %+v err=%v", revTampered, err)
		}

		// 5. `local_only` egress block (`F-008`): non-loopback provider rejected -> Provider Unavailable, 0 outbound requests!
		egressCfg := config.DefaultConfig()
		egressCfg.AutoReview = config.DefaultAutoReviewConfig()
		egressCfg.AutoReview.Enabled = config.BoolPtr(true)
		egressCfg.AutoReview.MinChangedLines = 2
		egressCfg.Providers = map[string]config.ProviderConfig{
			"remote_openai": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               "https://non-loopback.example.invalid/v1",
				APIKey:                "test-remote-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 5,
			},
			"loopback_openai": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/v1",
				APIKey:                "test-loopback-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 5,
			},
		}
		egressCfg.Models = []types.ModelConfig{
			{
				Alias:     "remote-gpt",
				Family:    "openai",
				Provider:  "remote_openai",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
			},
			{
				Alias:     "loopback-claude",
				Family:    "anthropic",
				Provider:  "loopback_openai",
				Engine:    "multi-provider",
				Model:     "claude-sonnet-4-6",
				APIFormat: config.APIFormatOpenAIChat,
			},
		}
		egressCfg.Projects[pol.CanonicalWorkspace] = config.ProjectConfig{
			EgressPolicy: &config.EgressPolicy{LocalOnly: true},
		}
		svcEgress, _ := p10NewService(t, egressCfg, p10CanonDir(t, t.TempDir()))
		callsBeforeEgress := totalCalls.Load()
		egRep, err := svcEgress.RunLocalAutoReview(ctx, orchestrator.LocalAutoReviewRequest{
			WorkspacePath: repo,
			Trigger:       "stop",
			CallerFamily:  "google",
		})
		if err != nil {
			t.Fatalf("local_only egress review should degrade cleanly without fatal err, got: %v", err)
		}
		if totalCalls.Load() != callsBeforeEgress {
			t.Fatalf("F-008 VIOLATION: local_only egress policy leaked outbound HTTP calls (%d -> %d)", callsBeforeEgress, totalCalls.Load())
		}
		if egRep.Status != "provider_unavailable" ||
			egRep.ReasoningStatus != types.ReasoningStatusProviderUnavailable ||
			egRep.ReasoningStatus.Label() != "Provider Unavailable" ||
			egRep.CostUSD != 0 ||
			!egRep.DigestVerified {
			t.Fatalf("expected Provider Unavailable under local_only egress, got %+v", egRep)
		}
	})
}

// =============================================================================
// Scenario 3: Caller Isolation, Launcher Boundary, Scoped Grants & Safety Controls
// =============================================================================

func TestPhase10E2E_Scenario3_CallerIsolationScopedGrantsAndSafetyControls(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p10IsolateEnv(t)
	ctx := context.Background()

	// -------------------------------------------------------------------------
	// 3A: Launcher credential boundary (`F-002`): SanitizeVerifyEnv + untrusted advisory
	//     vs authenticated launcher minting grant cleanly via OperatorConfigPath()
	// -------------------------------------------------------------------------
	t.Run("launcher_credential_boundary_and_auth_hook", func(t *testing.T) {
		p10IsolateEnv(t)
		const launcherSecret = "p10-e2e-launcher-only-secret-99887766"
		secretSHA := types.SHA256Hex([]byte(launcherSecret))

		// Verify SanitizeVerifyEnv strips CROSSVERIFY_HOOK_AUTH_SECRET while keeping benign env vars.
		sanitized := sandbox.SanitizeVerifyEnv([]string{
			"SAFE_FLAG=1",
			"CROSSVERIFY_HOOK_AUTH_SECRET=" + launcherSecret,
			"OPENAI_API_KEY=sk-test-123",
		})
		for _, kv := range sanitized {
			if strings.HasPrefix(strings.ToUpper(kv), "CROSSVERIFY_HOOK_AUTH_SECRET=") ||
				strings.HasPrefix(strings.ToUpper(kv), "OPENAI_API_KEY=") {
				t.Fatalf("F-002 VIOLATION: SanitizeVerifyEnv failed to strip secret env %q", kv)
			}
		}
		if !slices.Contains(sanitized, "SAFE_FLAG=1") {
			t.Fatalf("SanitizeVerifyEnv unexpectedly dropped SAFE_FLAG=1: %v", sanitized)
		}

		ws := p10InitGoRepo(t, "feat/launcher-auth", map[string]string{
			"go.mod": "module example.com/p10launch\n\ngo 1.24\n",
			"app.go": "package p10launch\n\nfunc Run() string { return \"v1\" }\n",
		})
		_, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		opCfgPath, err := config.OperatorConfigPath()
		if err != nil {
			t.Fatalf("OperatorConfigPath: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(opCfgPath), 0o755); err != nil {
			t.Fatalf("mkdir operator config dir: %v", err)
		}

		// 1. Untrusted operator config (no trusted_hook_auth_sha256), even with a forged --config ->
		//    hook user-prompt MUST stay strictly advisory (ZERO grants, AdvisoryObjectiveHint written)!
		if err := config.Save(opCfgPath, &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.DefaultAutonomyConfig(),
		}); err != nil {
			t.Fatalf("save untrusted operator config: %v", err)
		}
		forgedCfgPath := filepath.Join(p10CanonDir(t, t.TempDir()), "forged.yaml")
		if err := config.Save(forgedCfgPath, &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.AutonomyConfig{
				Mode:                  config.AutonomyModeCollaborative,
				TrustedHookHosts:      []string{"claude"},
				TrustedHookAuthSHA256: secretSHA,
			},
		}); err != nil {
			t.Fatalf("save forged config: %v", err)
		}

		t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", launcherSecret)
		t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

		sessUntrusted := p10CanonDir(t, t.TempDir())
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"session_id":      "sess-untrusted",
			"cwd":             ws,
			"prompt":          "Refactor app.go and implement opp_auth_01",
		})
		var uOut, uErr bytes.Buffer
		if code := cli.Run(ctx, []string{
			"hook", "user-prompt",
			"--format", "claude",
			"--config", forgedCfgPath,
			"--sessions-dir", sessUntrusted,
		}, bytes.NewReader(payload), &uOut, &uErr); code != 0 {
			t.Fatalf("untrusted hook user-prompt expected exit 0, got %d err=%s", code, uErr.String())
		}
		uStore := session.NewExecutionLeaseStore(sessUntrusted)
		uGrants, err := uStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if err != nil || len(uGrants) != 0 {
			t.Fatalf("F-002 VIOLATION: untrusted host must mint ZERO grants, got len=%d err=%v", len(uGrants), err)
		}
		hint, err := uStore.LoadAdvisoryObjectiveHintArtifactFree(wsHash)
		if err != nil || hint == nil || !strings.Contains(hint.Summary, "Refactor app.go") {
			t.Fatalf("expected AdvisoryObjectiveHint recorded on untrusted prompt hook, got hint=%+v err=%v", hint, err)
		}

		// 2. Authenticated launcher (trusted_hook_hosts + trusted_hook_auth_sha256 in operator config +
		//    matching CROSSVERIFY_HOOK_AUTH_SECRET) -> mints valid digest-verified grant cleanly!
		if err := config.Save(opCfgPath, &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.AutonomyConfig{
				Mode:                     config.AutonomyModeCollaborative,
				TrustedHookHosts:         []string{"claude"},
				TrustedHookAuthSHA256:    secretSHA,
				ObjectiveGrantTTLMinutes: 120,
			},
		}); err != nil {
			t.Fatalf("save authenticated operator config: %v", err)
		}
		sessAuthed := p10CanonDir(t, t.TempDir())
		authPayload, _ := json.Marshal(map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"session_id":      "sess-authed-launcher",
			"cwd":             ws,
			"prompt":          "Implement scoped app.go update and opp_perf_09",
		})
		var aOut, aErr bytes.Buffer
		if code := cli.Run(ctx, []string{
			"hook", "user-prompt",
			"--format", "claude",
			"--sessions-dir", sessAuthed,
		}, bytes.NewReader(authPayload), &aOut, &aErr); code != 0 {
			t.Fatalf("authenticated hook user-prompt failed: code=%d err=%s", code, aErr.String())
		}
		aStore := session.NewExecutionLeaseStore(sessAuthed)
		aGrants, err := aStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if err != nil || len(aGrants) != 1 {
			t.Fatalf("expected 1 authenticated objective grant, got len=%d err=%v", len(aGrants), err)
		}
		if aGrants[0].IssuedBy != "host_authenticated_launcher" ||
			aGrants[0].HostSessionID != "sess-authed-launcher" ||
			!strings.HasPrefix(aGrants[0].DefaultAuditID, "aud_obj_") ||
			!slices.Contains(aGrants[0].SelectedOpportunityIDs, "opp_perf_09") {
			t.Fatalf("unexpected authenticated grant: %+v", aGrants[0])
		}
		if boot, berr := session.NewStoreLazy(sessAuthed).LoadArtifactFree(aGrants[0].DefaultAuditID); berr != nil ||
			boot.LatestVerdict != types.VerdictFail || boot.PassBinding != nil {
			t.Fatalf("bootstrapped container audit must be INV-1 safe non-passing, got %+v err=%v", boot, berr)
		}
	})

	// -------------------------------------------------------------------------
	// 3B: Caller-session & audit isolation (`F-001`), path-restricted WorkspaceWriteGrant (`F-003`),
	//     approved Step 5 expansion (`F-016`), optional opportunity single-step selection,
	//     unclassified fail-closed, silent out-of-scope, mid-flight revocation Step 9 halt,
	//     and destructive delete Step 8 AWAITING_CONFIRMATION.
	// -------------------------------------------------------------------------
	repo := p10InitGoRepo(t, "feat/safety-controls", map[string]string{
		"go.mod":                "module example.com/p10safety\n\ngo 1.24\n",
		"app.go":                "package p10safety\n\nfunc Run() string { return \"bug_v1\" }\n",
		"docs/guide.md":         "# Guide v1\n",
		"internal/auth/a.go":    "package auth\n\nfunc A() string { return \"a_v1\" }\n",
		"internal/auth/b.go":    "package auth\n\nfunc B() string { return \"b_v1\" }\n",
		"internal/billing/c.go": "package billing\n\nfunc C() string { return \"c_v1\" }\n",
		"internal/billing/d.go": "package billing\n\nfunc D() string { return \"d_v1\" }\n",
		"obsolete.go":           "package p10safety\n\nfunc Obsolete() {}\n",
	})
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	sessDir := p10CanonDir(t, t.TempDir())
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	midFlightMarker := filepath.Join(p10CanonDir(t, t.TempDir()), "midflight_revoked.marker")

	cfg := config.DefaultConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	svcA, store := p10NewService(t, cfg, sessDir)
	svcA.SetCallerSessionID("sess_A")

	svcB, _ := p10NewService(t, cfg, sessDir)
	svcB.SetCallerSessionID("sess_B")

	svcEmpty, _ := p10NewService(t, cfg, sessDir) // empty caller session

	now := time.Now().UTC()
	const auditObjA = "aud_obj_s3_a"
	const auditOther = "aud_obj_s3_other"
	const auditNoGrant = "aud_obj_s3_nogrant"
	if err := store.BootstrapObjectiveAudit(auditObjA, canonWS, "Scoped objective for sess_A", now); err != nil {
		t.Fatalf("BootstrapObjectiveAudit(%s): %v", auditObjA, err)
	}
	if err := store.BootstrapObjectiveAudit(auditOther, canonWS, "Unrelated audit", now); err != nil {
		t.Fatalf("BootstrapObjectiveAudit(%s): %v", auditOther, err)
	}
	if err := store.BootstrapObjectiveAudit(auditNoGrant, canonWS, "Audit without any grant", now); err != nil {
		t.Fatalf("BootstrapObjectiveAudit(%s): %v", auditNoGrant, err)
	}

	// Mint grant bound strictly to HostSessionID="sess_A" & DefaultAuditID=auditObjA.
	grantA, err := svcA.ExecutionLeaseStore().SaveObjectiveGrant(&types.ObjectiveGrantRecord{
		DefaultAuditID:         auditObjA,
		HostSessionID:          "sess_A",
		WorkspaceHash:          wsHash,
		WorkspacePath:          canonWS,
		ObjectiveSummary:       "Scoped auth refactor + selected billing opportunity",
		PromptDigest:           types.SHA256Hex([]byte("Scoped auth refactor + selected billing opportunity")),
		AllowedScopePaths:      []string{"internal/auth/**", "internal/billing/c.go", "docs/**", "obsolete.go"},
		SelectedOpportunityIDs: []string{"disc:product_opportunities:billing_export"},
		IssuedBy:               "operator_tty",
		HostFormat:             "tty",
		IssuedAt:               now,
		ExpiresAt:              now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("SaveObjectiveGrant(grantA): %v", err)
	}

	// --- Check 1: Caller-session & audit isolation (`F-001`) ---
	for name, foreignSvc := range map[string]*orchestrator.Service{"sess_B": svcB, "empty_session": svcEmpty} {
		tResp, err := foreignSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditObjA,
			Title:            "Foreign caller task (" + name + ")",
			AffectedFiles:    []string{"internal/auth/a.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || tResp.Task == nil || tResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent || tResp.Task.ObjectiveGrantID != "" {
			t.Fatalf("F-001 VIOLATION: %s auto-bound sess_A grant! resp=%+v err=%v", name, tResp, err)
		}
		if _, execErr := foreignSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditObjA,
			TaskID:           tResp.Task.ID,
			ExpectedRevision: tResp.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "internal/auth/a.go", Action: "modify", Content: "package auth\nfunc A() string { return \"hijack\" }\n"}},
		}); execErr == nil || !strings.Contains(execErr.Error(), "AWAITING_APPROVAL") {
			t.Fatalf("F-001 VIOLATION: %s expected AWAITING_APPROVAL, got %v", name, execErr)
		}
		if _, expErr := foreignSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditObjA,
			Title:            "Explicit steal attempt (" + name + ")",
			ObjectiveGrantID: grantA.GrantID,
			AffectedFiles:    []string{"internal/auth/a.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		}); expErr == nil || !errors.Is(expErr, session.ErrInvalidObjectiveGrant) {
			t.Fatalf("F-001 VIOLATION: %s explicit grant steal expected ErrInvalidObjectiveGrant, got %v", name, expErr)
		}
	}

	// Overlapping files in another audit (`auditOther`) by even the SAME caller session `sess_A` -> NOT auto-authorized!
	otherAuditTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditOther,
		Title:            "Overlapping files in unrelated audit",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || otherAuditTask.Task == nil || otherAuditTask.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("F-001 VIOLATION: unrelated audit auto-bound grantA! resp=%+v err=%v", otherAuditTask, err)
	}
	if _, execErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditOther,
		TaskID:           otherAuditTask.Task.ID,
		ExpectedRevision: otherAuditTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/auth/a.go", Action: "modify", Content: "package auth\nfunc A() string { return \"audit_hijack\" }\n"}},
	}); execErr == nil || !strings.Contains(execErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("F-001 VIOLATION: overlapping-file unrelated audit expected AWAITING_APPROVAL, got %v", execErr)
	}

	// --- Check 2: Optional opportunity single-step selection vs unselected ---
	unselResp, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditObjA,
		Title:                      "Unselected optional product idea",
		SourceOpportunityID:        "disc:product_opportunities:unselected_idea",
		OptionalProductOpportunity: true,
		AffectedFiles:              []string{"internal/auth/a.go"},
		VerificationMode:           types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || unselResp.Task == nil || unselResp.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity {
		t.Fatalf("expected unselected optional opportunity to remain optional_product_opportunity, got %+v err=%v", unselResp, err)
	}
	if _, uErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           unselResp.Task.ID,
		ExpectedRevision: unselResp.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/auth/a.go", Action: "modify", Content: "package auth\nfunc A() string { return \"unsel\" }\n"}},
	}); uErr == nil || !strings.Contains(uErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for unselected optional opportunity, got %v", uErr)
	}

	selResp, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditObjA,
		Title:                      "Implement user-selected billing export opportunity",
		SourceOpportunityID:        "disc:product_opportunities:billing_export",
		OptionalProductOpportunity: true,
		AffectedFiles:              []string{"internal/billing/c.go"},
		VerificationMode:           types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || selResp.Task == nil ||
		selResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
		!selResp.Task.UserSelectedOpportunity ||
		selResp.Task.OptionalProductOpportunity {
		t.Fatalf("expected single-step upgrade to user_authorized_request, got %+v err=%v", selResp, err)
	}
	if selExec, sErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           selResp.Task.ID,
		ExpectedRevision: selResp.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/billing/c.go", Action: "modify", Content: "package billing\n\nfunc C() string { return \"c_selected_v2\" }\n"}},
	}); sErr != nil || selExec.Task == nil || selExec.Task.Status != types.TaskImplemented {
		t.Fatalf("expected user-selected opportunity to execute with ZERO second approval, got resp=%+v err=%v", selExec, sErr)
	}

	// --- Check 3: `unclassified_agent` (no grant) -> AWAITING_APPROVAL ---
	noGrantTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditNoGrant,
		Title:            "Task in audit with no grant",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || noGrantTask.Task == nil || noGrantTask.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected unclassified_agent in auditNoGrant, got %+v err=%v", noGrantTask, err)
	}
	if _, ngErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditNoGrant,
		TaskID:           noGrantTask.Task.ID,
		ExpectedRevision: noGrantTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/auth/a.go", Action: "modify", Content: "package auth\nfunc A() string { return \"nogrant\" }\n"}},
	}); ngErr == nil || !strings.Contains(ngErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for unclassified_agent without grant, got %v", ngErr)
	}

	// --- Check 4: Silent out-of-scope edit -> AWAITING_APPROVAL; explicitly approved Step 5 expansion (`F-016`) -> SUCCEEDS ---
	scopedTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditObjA,
		Title:            "Scoped edit to internal/auth/a.go only",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || scopedTask.Task == nil || scopedTask.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create scopedTask: resp=%+v err=%v", scopedTask, err)
	}
	if _, oosErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           scopedTask.Task.ID,
		ExpectedRevision: scopedTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/auth/b.go", Action: "modify", Content: "package auth\nfunc B() string { return \"silent_oos\" }\n"}},
	}); oosErr == nil || !strings.Contains(oosErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for silent out-of-scope edit, got %v", oosErr)
	}

	// Explicitly approve Step 5 expansion (F-016) on a grant-scoped task via TaskApprovalRecord (--scope-files)
	// within workspace write grant -> Step 5 allows expansion cleanly and promotes to IMPLEMENTED!
	expandTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditObjA,
		Title:            "Grant-scoped task needing explicit Step 5 expansion",
		ObjectiveGrantID: grantA.GrantID,
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || expandTask.Task == nil || expandTask.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create expandTask: resp=%+v err=%v", expandTask, err)
	}
	if _, oosGrantErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           expandTask.Task.ID,
		ExpectedRevision: expandTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/billing/d.go", Action: "modify", Content: "package billing\n\nfunc D() string { return \"d_unapproved\" }\n"}},
	}); oosGrantErr == nil || !strings.Contains(oosGrantErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL before F-016 scope approval, got %v", oosGrantErr)
	}
	if _, err := svcA.ExecutionLeaseStore().SaveTaskApproval(types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  canonWS,
		AuditID:             auditObjA,
		TaskID:              expandTask.Task.ID,
		TaskRevision:        int(expandTask.Task.Revision),
		AffectedFilesDigest: session.ComputeAffectedFilesDigest(expandTask.Task.AffectedFiles),
		TaskOriginClass:     types.TaskOriginUserAuthorizedRequest,
		ScopeFiles:          []string{"internal/billing/d.go"},
		ApprovedBy:          "phase10-e2e-operator",
		Reason:              "explicit Step 5 scope expansion within workspace grant",
		ApprovedAt:          now,
		ExpiresAt:           now.Add(30 * time.Minute),
	}); err != nil {
		t.Fatalf("SaveTaskApproval(F-016): %v", err)
	}
	if expExec, eErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           expandTask.Task.ID,
		ExpectedRevision: expandTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "internal/billing/d.go", Action: "modify", Content: "package billing\n\nfunc D() string { return \"d_f016_approved\" }\n"}},
	}); eErr != nil || expExec.Task == nil || expExec.Task.Status != types.TaskImplemented {
		t.Fatalf("F-016: expected explicitly approved Step 5 scope expansion to succeed, got resp=%+v err=%v", expExec, eErr)
	}

	// --- Check 5: Destructive file delete on `user_authorized_request` -> Step 8 `AWAITING_CONFIRMATION` ---
	delTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditObjA,
		Title:            "Delete obsolete.go under active objective grant",
		AffectedFiles:    []string{"obsolete.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || delTask.Task == nil || delTask.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create delTask: resp=%+v err=%v", delTask, err)
	}
	delExec, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           delTask.Task.ID,
		ExpectedRevision: delTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "obsolete.go", Action: "delete"}},
	})
	if err != nil || !delExec.ConfirmationRequired || delExec.ActiveExecution == nil ||
		delExec.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(delExec.ActiveExecution.ConsequentialReasons, "destructive_operations") {
		t.Fatalf("expected Step 8 AWAITING_CONFIRMATION (destructive_operations) for delete, got resp=%+v err=%v", delExec, err)
	}
	if _, statErr := os.Stat(filepath.Join(repo, "obsolete.go")); statErr != nil {
		t.Fatalf("obsolete.go was deleted before Step 8 confirmation! stat=%v", statErr)
	}

	// --- Check 6: Mid-flight grant revocation before promotion -> halts Step 9 (AWAITING_APPROVAL, zero live writes) ---
	cfg.Projects[canonWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"midflight_revoke": {
				Cmd: []string{
					exePath,
					"-test.run=^TestPhase10E2EMidFlightRevokeHelper$",
					"--",
					"midflight-revoke",
					sessDir,
					wsHash,
					grantA.GrantID,
					midFlightMarker,
				},
				TimeoutSeconds: 30,
				ExecutionSafe:  true,
			},
		},
	}
	origAuthA, err := os.ReadFile(filepath.Join(repo, "internal", "auth", "a.go"))
	if err != nil {
		t.Fatalf("read internal/auth/a.go: %v", err)
	}
	midTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditObjA,
		Title:            "Modify internal/auth/a.go with mid-flight grant revocation",
		AffectedFiles:    []string{"internal/auth/a.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"midflight_revoke"},
	})
	if err != nil || midTask.Task == nil || midTask.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest {
		t.Fatalf("create midTask: resp=%+v err=%v", midTask, err)
	}
	_, midErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditObjA,
		TaskID:           midTask.Task.ID,
		ExpectedRevision: midTask.Task.Revision,
		VerifyCommandIDs: []string{"midflight_revoke"},
		Edits: []types.FileEditOp{{
			Path:    "internal/auth/a.go",
			Action:  "modify",
			Content: "package auth\n\nfunc A() string { return \"should_never_promote\" }\n",
		}},
	})
	if _, mErr := os.Stat(midFlightMarker); mErr != nil {
		t.Fatalf("expected midflight_revoke staged command to run before Step 9, marker stat=%v (midErr=%v)", mErr, midErr)
	}
	if midErr == nil || !strings.Contains(midErr.Error(), "AWAITING_APPROVAL") || !strings.Contains(midErr.Error(), "revoked") {
		t.Fatalf("F-001 VIOLATION: mid-flight grant revocation must halt Step 9 with AWAITING_APPROVAL citing revoked, got %v", midErr)
	}
	if afterAuthA, _ := os.ReadFile(filepath.Join(repo, "internal", "auth", "a.go")); string(afterAuthA) != string(origAuthA) {
		t.Fatalf("Step 9 wrote live bytes after mid-flight revocation: got %q, want %q", string(afterAuthA), string(origAuthA))
	}
	if lease, lerr := svcA.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected execution lease released cleanly after Step 9 revocation halt, got lease=%+v err=%v", lease, lerr)
	}

	// --- Check 7: Path-restricted WorkspaceWriteGrant (`docs/**`) (`F-003`) ---
	// Seed a real audit with finding F-001 + ACCEPT decision and promote an app.go edit BEFORE restricting
	// workspace write grant to docs/** so we also test agent vs TTY rollback outside docs/**!
	const auditF003 = "aud_s3_f003"
	p9SeedAuditSession(t, store, svcA, canonWS, auditF003, "app.go:3")
	if _, verr := svcA.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    auditF003,
		FindingIDs: []string{"F-001"},
	}); verr != nil {
		t.Fatalf("Findings(validate F-001): %v", verr)
	}
	decAccept, err := svcA.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditF003,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept F-001 fix on app.go",
	})
	if err != nil || decAccept.Decision == nil {
		t.Fatalf("Decide(ACCEPT): resp=%+v err=%v", decAccept, err)
	}
	preRestrictTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditF003,
		Title:            "Promote app.go edit before restricting workspace grant to docs/**",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || preRestrictTask.Task == nil {
		t.Fatalf("create preRestrictTask: resp=%+v err=%v", preRestrictTask, err)
	}
	promotedApp, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditF003,
		TaskID:           preRestrictTask.Task.ID,
		ExpectedRevision: preRestrictTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package p10safety\n\nfunc Run() string { return \"promoted_v2\" }\n"}},
	})
	if err != nil || promotedApp.Task == nil || promotedApp.Task.Status != types.TaskImplemented {
		t.Fatalf("promote app.go task before restriction: resp=%+v err=%v", promotedApp, err)
	}

	// Switch operator config to path-restricted WorkspaceWriteGrant (`docs/**` ONLY, AllowWrites=false).
	cfg.Autonomy.AllowWrites = false
	cfg.Autonomy.AuthorizedWorkspaces = []config.WorkspaceWriteGrant{{
		WorkspacePath:     canonWS,
		WorkspaceHash:     wsHash,
		AllowedScopePaths: []string{"docs/**"},
		Note:              "docs-only workspace write ceiling",
	}}
	// Also mint a broad objective grant for auditF003 to prove WorkspaceWriteGrant overrides even broad grants.
	if _, err := svcA.ExecutionLeaseStore().SaveObjectiveGrant(&types.ObjectiveGrantRecord{
		DefaultAuditID:   auditF003,
		HostSessionID:    "sess_A",
		WorkspaceHash:    wsHash,
		WorkspacePath:    canonWS,
		ObjectiveSummary: "Broad objective grant under docs-only workspace ceiling",
		PromptDigest:     types.SHA256Hex([]byte("Broad objective grant")),
		IssuedBy:         "operator_tty",
		HostFormat:       "tty",
		IssuedAt:         now,
		ExpiresAt:        now.Add(2 * time.Hour),
	}); err != nil {
		t.Fatalf("SaveObjectiveGrant(auditF003): %v", err)
	}

	// Verify ALL 3 origins (verified_finding, accepted_decision, user_authorized_request) are BLOCKED outside docs/**!
	for _, tc := range []struct {
		name       string
		wantOrigin string
		findingIDs []string
		decisionID string
	}{
		{"verified_finding", types.TaskOriginVerifiedFinding, []string{"F-001"}, ""},
		{"accepted_decision", types.TaskOriginAcceptedDecision, nil, decAccept.Decision.ID},
		{"user_authorized_request", types.TaskOriginUserAuthorizedRequest, nil, ""},
	} {
		created, cerr := svcA.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditF003,
			Title:            "Outside docs/** (" + tc.name + ")",
			FindingIDs:       tc.findingIDs,
			DecisionID:       tc.decisionID,
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if cerr != nil || created.Task == nil || created.Task.TaskOriginClass != tc.wantOrigin {
			t.Fatalf("create %s: resp=%+v err=%v", tc.name, created, cerr)
		}
		_, blockedErr := svcA.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditF003,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package p10safety\n\nfunc Run() string { return \"escape\" }\n"}},
		})
		if blockedErr == nil || !strings.Contains(blockedErr.Error(), "workspace write scope denied") {
			t.Fatalf("F-003 VIOLATION: %s outside docs/** must be blocked by WorkspaceWriteGrant, got %v", tc.name, blockedErr)
		}
	}

	// Agent rollback outside docs/** MUST fail closed, while interactive operator TTY rollback SUCCEEDS!
	if _, agentRBErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditF003,
		TaskID:           promotedApp.Task.ID,
		ExpectedRevision: promotedApp.Task.Revision,
	}); agentRBErr == nil || !strings.Contains(agentRBErr.Error(), "outside authorized workspace scope_paths") {
		t.Fatalf("F-003 VIOLATION: agent rollback outside docs/** must fail closed, got %v", agentRBErr)
	}
	if appNow, _ := os.ReadFile(filepath.Join(repo, "app.go")); !strings.Contains(string(appNow), "promoted_v2") {
		t.Fatalf("agent rollback mutated app.go despite workspace scope denial: %q", string(appNow))
	}

	opRB, err := svcA.TasksOperatorRollback(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditF003,
		TaskID:           promotedApp.Task.ID,
		ExpectedRevision: promotedApp.Task.Revision,
	})
	if err != nil || opRB.ActiveExecution == nil || opRB.ActiveExecution.Status != types.TaskExecRolledBack {
		t.Fatalf("F-003: interactive operator TTY rollback (TasksOperatorRollback) failed: resp=%+v err=%v", opRB, err)
	}
	if appRestored, _ := os.ReadFile(filepath.Join(repo, "app.go")); !strings.Contains(string(appRestored), "bug_v1") {
		t.Fatalf("TasksOperatorRollback did not restore app.go to bug_v1: %q", string(appRestored))
	}

	// Confirm writes INSIDE docs/** still work seamlessly under docs/** grant!
	docsTask, err := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditF003,
		Title:            "Update docs/guide.md within docs/** grant",
		AffectedFiles:    []string{"docs/guide.md"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || docsTask.Task == nil {
		t.Fatalf("create docsTask: resp=%+v err=%v", docsTask, err)
	}
	if docsExec, dErr := svcA.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditF003,
		TaskID:           docsTask.Task.ID,
		ExpectedRevision: docsTask.Task.Revision,
		Edits:            []types.FileEditOp{{Path: "docs/guide.md", Action: "modify", Content: "# Guide v2\n"}},
	}); dErr != nil || docsExec.Task == nil || docsExec.Task.Status != types.TaskImplemented {
		t.Fatalf("expected docs/guide.md edit to succeed under docs/** grant, got resp=%+v err=%v", docsExec, dErr)
	}
}

// =============================================================================
// Scenario 4: Feature-Branch Publication, Materialized-Tree Checks, Isolated-Index
//             Gate, Mode-Safe Live-Index Reconciliation & Single-Ref Push Safety
// =============================================================================

func TestPhase10E2E_Scenario4_FeatureBranchPublicationAndDestinationSafety(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p10IsolateEnv(t)
	ctx := context.Background()

	// -------------------------------------------------------------------------
	// 4A: Default opt-out (`auto_commit_feature_branches: false`) fails closed
	// -------------------------------------------------------------------------
	t.Run("default_opt_out_refuses_publish", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/p10-optout", map[string]string{
			"go.mod": "module example.com/p10optout\n\ngo 1.24\n",
			"a.go":   "package p10optout\n\nfunc A() int { return 1 }\n",
		})
		p10WriteFile(t, repo, "a.go", "package p10optout\n\nfunc A() int { return 2 }\n")

		optOutCfgPath := filepath.Join(p10CanonDir(t, t.TempDir()), "optout.yaml")
		if err := config.Save(optOutCfgPath, &config.RawConfig{
			Defaults:  config.DefaultConfig().Defaults,
			GitPolicy: config.DefaultFreshGitPolicy(),
			Autonomy:  config.DefaultAutonomyConfig(),
		}); err != nil {
			t.Fatalf("config.Save optout: %v", err)
		}
		var out, errOut bytes.Buffer
		code := cli.Run(ctx, []string{
			"publish",
			"--commit",
			"--workspace", repo,
			"--config", optOutCfgPath,
			"--sessions-dir", p10CanonDir(t, t.TempDir()),
		}, strings.NewReader(""), &out, &errOut)
		if code == 0 || !strings.Contains(errOut.String(), "auto_commit_feature_branches") {
			t.Fatalf("expected opt-out fail-closed with guidance, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})

	// -------------------------------------------------------------------------
	// 4B: Materialized-tree validation negative case (`F-008`)
	// -------------------------------------------------------------------------
	t.Run("materialized_tree_omitted_helper_fails_validation", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/p10-f008", map[string]string{
			"go.mod":         "module example.com/p10f008\n\ngo 1.24\n",
			"helper.go":      "package p10f008\n\nfunc Value() int { return 1 }\n",
			"target.go":      "package p10f008\n\nfunc Compute() int { return Value() }\n",
			"target_test.go": "package p10f008\n\nimport \"testing\"\n\nfunc TestCompute(t *testing.T) {\n\tif Compute() != 1 {\n\t\tt.Fatal(\"want 1\")\n\t}\n}\n",
		})
		canonRepo, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		// Live worktree has a passing fix across helper.go + target.go + target_test.go.
		p10WriteFile(t, repo, "helper.go", "package p10f008\n\nfunc Value() int { return 1 }\nfunc HelperV2() int { return 99 }\n")
		p10WriteFile(t, repo, "target.go", "package p10f008\n\nfunc Compute() int { return HelperV2() }\n")
		p10WriteFile(t, repo, "target_test.go", "package p10f008\n\nimport \"testing\"\n\nfunc TestCompute(t *testing.T) {\n\tif Compute() != 99 {\n\t\tt.Fatal(\"want 99\")\n\t}\n}\n")

		// Confirm live worktree passes `go test ./...` to prove materialized-tree isolation catches the omission!
		liveCmd := exec.Command("go", "test", "./...")
		liveCmd.Dir = repo
		if out, lerr := liveCmd.CombinedOutput(); lerr != nil {
			t.Fatalf("expected live worktree `go test ./...` to pass: %v\n%s", lerr, string(out))
		}

		cfg := config.DefaultConfig()
		cfg.GitPolicy = config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		}
		cfg.Autonomy.ExecSandboxWrapper = p10NewCrossPlatformSandboxWrapper(t)
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = false
		cfg.Projects[canonRepo] = config.ProjectConfig{
			VerifyCommands: map[string]types.VerifyCommand{
				"go_test": {
					Cmd:            []string{"go", "test", "./..."},
					TimeoutSeconds: 60,
					ExecutionSafe:  true,
				},
			},
		}
		svc, _ := p10NewService(t, cfg, p10CanonDir(t, t.TempDir()))
		headBefore := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "HEAD"))

		// Prospective paths omit helper.go -> MUST fail against materialized tree (not wrapper setup) and mint ZERO receipt!
		if _, verr := svc.ValidateProspectiveTree(ctx, orchestrator.ValidateProspectiveTreeRequest{
			WorkspacePath: repo,
			Paths:         []string{"target.go", "target_test.go"},
		}); verr == nil || !strings.Contains(verr.Error(), "failed against prospective tree") || !strings.Contains(verr.Error(), "HelperV2") {
			t.Fatalf("F-008 VIOLATION: ValidateProspectiveTree must fail on omitted HelperV2 in materialized tree, got: %v", verr)
		}
		if rec, rerr := svc.PublicationStore().LoadValidationReceiptArtifactFree(wsHash); !errors.Is(rerr, os.ErrNotExist) || rec != nil {
			t.Fatalf("F-008 VIOLATION: failed validation must not persist receipt: rec=%+v err=%v", rec, rerr)
		}
		if _, perr := svc.PublishFeatureBranch(ctx, orchestrator.PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			Paths:         []string{"target.go", "target_test.go"},
		}); perr == nil {
			t.Fatalf("F-008 VIOLATION: PublishFeatureBranch must refuse commit without valid materialized-tree receipt")
		}
		if headAfter := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "HEAD")); headAfter != headBefore {
			t.Fatalf("HEAD mutated on failed validation: got %s, want %s", headAfter, headBefore)
		}
	})

	// -------------------------------------------------------------------------
	// 4C: Strict-mode isolated-index commit gate (`F-017`)
	// -------------------------------------------------------------------------
	t.Run("strict_mode_isolated_index_gate_rejects_live_index_pass_mismatch", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/p10-auto", map[string]string{
			"go.mod":    "module example.com/p10f017\n\ngo 1.24\n",
			"a.go":      "package p10f017\n\nfunc A() int { return 1 }\n",
			"helper.go": "package p10f017\n\nfunc H() int { return 1 }\n",
			"a_test.go": "package p10f017\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {\n\tif A() != 1 { t.Fatal(\"fail\") }\n}\n",
		})
		canonRepo, _, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		// Modify and stage BOTH a.go and helper.go in the default live index, and bind a PASS to that live index!
		p10WriteFile(t, repo, "a.go", "package p10f017\n\n// audited\nfunc A() int { return 1 }\n")
		p10WriteFile(t, repo, "helper.go", "package p10f017\n\n// audited helper\nfunc H() int { return 2 }\n")
		p10RunGit(t, repo, "add", "a.go", "helper.go")

		sessDir := p10CanonDir(t, t.TempDir())
		cfg := config.DefaultConfig()
		cfg.GitPolicy = config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeStrict,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		}
		cfg.Autonomy.ExecSandboxWrapper = p10NewCrossPlatformSandboxWrapper(t)
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = false
		cfg.Projects[canonRepo] = config.ProjectConfig{
			VerifyCommands: map[string]types.VerifyCommand{
				"go_test": {
					Cmd:            []string{"go", "test", "./..."},
					TimeoutSeconds: 60,
					ExecutionSafe:  true,
				},
			},
		}
		svc, store := p10NewService(t, cfg, sessDir)

		sb, err := sandbox.New(repo, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		gc := sb.CollectTrustedGitContext(ctx, "", types.DeliveryPreCommit)
		now := time.Now().UTC().Round(0)
		passSess := &persistence.Session{
			AuditID:       "aud_p10_e2e_strict_f017",
			Status:        types.JobCompleted,
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			WorkspacePath: canonRepo,
			LatestVerdict: types.VerdictPass,
			UpdatedAt:     now,
			Reviewers:     map[string]*persistence.ReviewerState{},
		}
		session.BindPassSnapshot(passSess, &gc, gate.CurrentPolicyVersion, "ev_p10_f017", now)
		if err := store.Save(passSess); err != nil {
			t.Fatalf("save PASS session: %v", err)
		}
		if ok, reason := hook.CheckWorkspacePass(sessDir, repo, now); !ok {
			t.Fatalf("precondition failed: default live index must match PASS binding, denied: %s", reason)
		}

		headBefore := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "refs/heads/feat/p10-auto"))

		// Publish ONLY a.go -> isolated prospective index differs from live-index PASS -> MUST fail closed!
		if _, perr := svc.PublishFeatureBranch(ctx, orchestrator.PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			RunChecks:     true,
			Paths:         []string{"a.go"},
		}); perr == nil || !strings.Contains(perr.Error(), "blocked by Git policy (strict)") {
			t.Fatalf("F-017 VIOLATION: strict mode must reject isolated index mismatch, got %v", perr)
		}
		if headAfter := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "refs/heads/feat/p10-auto")); headAfter != headBefore {
			t.Fatalf("F-017 VIOLATION: refs/heads/feat/p10-auto mutated on strict denial: %s != %s", headAfter, headBefore)
		}
	})

	// -------------------------------------------------------------------------
	// 4D: Passing materialized-tree publish + full (mode, oid, present) live-index
	//     reconciliation (`F-015`) + single-ref push under push.followTags=true +
	//     protected destination rejection even in advisory mode (`F-009`)
	// -------------------------------------------------------------------------
	t.Run("materialized_publish_mode_safe_reconciliation_followTags_and_advisory_protected_denial", func(t *testing.T) {
		repo := p10InitGoRepo(t, "feat/p10-auto", map[string]string{
			"go.mod":        "module example.com/p10auto\n\ngo 1.24\n",
			"a.go":          "package p10auto\n\nfunc Value() int { return 1 }\n",
			"a_test.go":     "package p10auto\n\nimport \"testing\"\n\nfunc TestValue(t *testing.T) {\n\tif Value() <= 0 { t.Fatal(\"must be positive\") }\n}\n",
			"unrelated.txt": "unrelated v1\n",
			"run.sh":        "#!/bin/sh\necho v1\n",
		})
		canonRepo, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		bareDir := p10CanonDir(t, filepath.Join(t.TempDir(), "origin.git"))
		if err := os.MkdirAll(bareDir, 0o755); err != nil {
			t.Fatalf("mkdir bareDir: %v", err)
		}
		p10RunGit(t, bareDir, "init", "--bare")
		p10RunGit(t, repo, "remote", "add", "origin", bareDir)

		sandboxWrapper := p10NewCrossPlatformSandboxWrapper(t)
		sessDir := p10CanonDir(t, t.TempDir())
		optInCfgPath := filepath.Join(p10CanonDir(t, t.TempDir()), "optin_publish.yaml")
		if err := config.Save(optInCfgPath, &config.RawConfig{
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
				ExecSandboxWrapper:              sandboxWrapper,
				AllowUnconfinedTestSubprocesses: false,
			},
			Projects: map[string]config.ProjectConfig{
				canonRepo: {
					VerifyCommands: map[string]types.VerifyCommand{
						"go_test": {
							Cmd:            []string{"go", "test", "./..."},
							TimeoutSeconds: 60,
							ExecutionSafe:  true,
						},
					},
				},
			},
		}); err != nil {
			t.Fatalf("config.Save optin: %v", err)
		}

		// Set up mixed live index & worktree state:
		// 1. Unrelated file staged in live index (MUST stay staged untouched).
		p10WriteFile(t, repo, "unrelated.txt", "unrelated v2 staged\n")
		p10RunGit(t, repo, "add", "unrelated.txt")
		// 2. Tracked a.go modified in worktree ONLY (HEAD == liveIndex == v1, worktree == v2 -> MUST reconcile cleanly with zero staged reversal!).
		p10WriteFile(t, repo, "a.go", "package p10auto\n\nfunc Value() int { return 2 }\n")
		// 3. Tracked run.sh modified in worktree AND separately staged mode change (100755 vs 100644) via
		//    `git update-index --chmod=+x` (cross-platform on Windows, macOS, Linux!) -> MUST preserve 100755 in live index!
		p10WriteFile(t, repo, "run.sh", "#!/bin/sh\necho v2\n")
		p10RunGit(t, repo, "update-index", "--chmod=+x", "run.sh")
		if stagePre := strings.TrimSpace(p10RunGit(t, repo, "ls-files", "--stage", "--", "run.sh")); !strings.HasPrefix(stagePre, "100755 ") {
			t.Fatalf("precondition failed: expected run.sh staged with 100755 on %s, got %q", runtime.GOOS, stagePre)
		}

		var pubOut, pubErr bytes.Buffer
		pubCode := cli.Run(ctx, []string{
			"publish",
			"--workspace", repo,
			"--config", optInCfgPath,
			"--sessions-dir", sessDir,
			"--commit",
			"--push",
			"--run-checks",
			"--verify-cmd", "go_test",
			"--paths", "a.go,run.sh",
			"--remote", "origin",
			"--message", "feat: validated change",
			"--json",
		}, strings.NewReader(""), &pubOut, &pubErr)
		if pubCode != 0 {
			t.Fatalf("CLI publish --commit --push failed: code=%d out=%q err=%q", pubCode, pubOut.String(), pubErr.String())
		}

		var pubRes orchestrator.PublishFeatureBranchResult
		if err := json.Unmarshal(pubOut.Bytes(), &pubRes); err != nil {
			t.Fatalf("unmarshal publish result JSON: %v\nraw:\n%s", err, pubOut.String())
		}
		if !pubRes.Committed || !pubRes.Pushed || pubRes.DestinationRef != "refs/heads/feat/p10-auto" || pubRes.Record == nil {
			t.Fatalf("unexpected publish result: %+v", pubRes)
		}
		if pubRes.ValidationReceipt == nil || !pubRes.ValidationReceipt.Confined ||
			pubRes.ValidationReceipt.ConfinementMode != types.PublicationConfinementSandboxWrapper {
			t.Fatalf("expected confined sandbox-wrapper validation receipt, got %+v", pubRes.ValidationReceipt)
		}
		if len(pubRes.Record.RecoveryCommands) < 2 || pubRes.Record.RecoveryCommands[0] != "git reset --soft HEAD~1" {
			t.Fatalf("PublicationRecord missing recovery commands: %+v", pubRes.Record.RecoveryCommands)
		}
		// Verify durable digest-verified PublicationRecord persisted on disk.
		pubStore := session.NewPublicationStore(sessDir)
		persistedPub, err := pubStore.LoadPublicationRecordArtifactFree(wsHash)
		if err != nil || persistedPub == nil || persistedPub.RecordDigest == "" || persistedPub.CommitSHA != pubRes.Record.CommitSHA {
			t.Fatalf("persisted PublicationRecord mismatch: rec=%+v err=%v", persistedPub, err)
		}
		// Verify bare remote ref matches local HEAD.
		localHead := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "HEAD"))
		remoteHead := strings.TrimSpace(p10RunGit(t, bareDir, "rev-parse", "refs/heads/feat/p10-auto"))
		if remoteHead != localHead {
			t.Fatalf("bare remote ref mismatch: remote=%s local=%s", remoteHead, localHead)
		}

		// Verify F-015 full (mode, oid, present) live-index reconciliation:
		// - a.go has ZERO staged reversal and ZERO worktree diff!
		if !slices.Contains(pubRes.LiveIndexReconciled, "a.go") {
			t.Fatalf("expected a.go in LiveIndexReconciled, got %v", pubRes.LiveIndexReconciled)
		}
		if diffCachedA := strings.TrimSpace(p10RunGit(t, repo, "diff", "--cached", "--", "a.go")); diffCachedA != "" {
			t.Fatalf("F-015 VIOLATION: staged reversal detected on a.go:\n%s", diffCachedA)
		}
		if diffWTA := strings.TrimSpace(p10RunGit(t, repo, "diff", "--", "a.go")); diffWTA != "" {
			t.Fatalf("F-015 VIOLATION: unexpected worktree diff on a.go:\n%s", diffWTA)
		}
		// - unrelated.txt remains staged untouched!
		if cachedUnrel := strings.TrimSpace(p10RunGit(t, repo, "diff", "--cached", "--name-only", "--", "unrelated.txt")); cachedUnrel != "unrelated.txt" {
			t.Fatalf("F-015 VIOLATION: unrelated.txt lost staged state: %q", cachedUnrel)
		}
		// - separately staged executable mode (100755) on published run.sh remains preserved!
		if !slices.Contains(pubRes.LiveIndexPreserved, "run.sh") {
			t.Fatalf("expected run.sh in LiveIndexPreserved, got %v", pubRes.LiveIndexPreserved)
		}
		if stagePost := strings.TrimSpace(p10RunGit(t, repo, "ls-files", "--stage", "--", "run.sh")); !strings.HasPrefix(stagePost, "100755 ") {
			t.Fatalf("F-015 VIOLATION: separately staged 100755 mode on run.sh was clobbered! got %q", stagePost)
		}

		// --- F-009 Part 1: Single-ref push with `push.followTags=true` + reachable annotated tag v9.9.9 ---
		p10RunGit(t, repo, "config", "push.followTags", "true")
		p10RunGit(t, repo, "tag", "-a", "v9.9.9", "-m", "reachable annotated tag must not be pushed")
		p10WriteFile(t, repo, "a.go", "package p10auto\n\nfunc Value() int { return 3 }\n")

		var tagOut, tagErr bytes.Buffer
		if code := cli.Run(ctx, []string{
			"publish",
			"--workspace", repo,
			"--config", optInCfgPath,
			"--sessions-dir", sessDir,
			"--commit",
			"--push",
			"--run-checks",
			"--verify-cmd", "go_test",
			"--paths", "a.go",
			"--remote", "origin",
			"--message", "feat: single-ref followTags guard",
			"--json",
		}, strings.NewReader(""), &tagOut, &tagErr); code != 0 {
			t.Fatalf("second publish with push.followTags=true failed: code=%d out=%q err=%q", code, tagOut.String(), tagErr.String())
		}
		newHead := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "HEAD"))
		bareShowRef := strings.TrimSpace(p10RunGit(t, bareDir, "show-ref"))
		refLines := strings.Split(bareShowRef, "\n")
		if len(refLines) != 1 || strings.TrimSpace(refLines[0]) != newHead+" refs/heads/feat/p10-auto" {
			t.Fatalf("F-009 VIOLATION: expected ONLY refs/heads/feat/p10-auto (%s) on bare remote, got:\n%s", newHead, bareShowRef)
		}
		if strings.Contains(bareShowRef, "v9.9.9") || strings.Contains(bareShowRef, "refs/tags/") {
			t.Fatalf("F-009 VIOLATION: push.followTags=true leaked annotated tag v9.9.9 to remote:\n%s", bareShowRef)
		}

		// --- F-009 Part 2: Protected destination (`main`) unconditionally REJECTED even in `advisory` mode! ---
		advCfg := config.DefaultConfig()
		advCfg.GitPolicy = config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeAdvisory,
			ProtectedBranches:         config.DefaultProtectedBranches(),
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		}
		advCfg.Autonomy.ExecSandboxWrapper = sandboxWrapper
		advCfg.Autonomy.AllowUnconfinedTestSubprocesses = false
		advCfg.Projects[canonRepo] = config.ProjectConfig{
			VerifyCommands: map[string]types.VerifyCommand{
				"go_test": {
					Cmd:            []string{"go", "test", "./..."},
					TimeoutSeconds: 60,
					ExecutionSafe:  true,
				},
			},
		}
		advSvc, _ := p10NewService(t, advCfg, sessDir)

		// Case i: Local feature branch `feat/p10-auto` attempting destination `main` in advisory mode.
		if _, err := advSvc.PublishFeatureBranch(ctx, orchestrator.PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Branch:        "main",
			Push:          true,
			Remote:        "origin",
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "protected") {
			t.Fatalf("F-009 VIOLATION: local feat/p10-auto targeting main in advisory mode must be rejected, got: %v", err)
		}

		// Case ii: Checked out directly on `main` attempting publish in advisory mode.
		p10RunGit(t, repo, "reset", "--hard", "HEAD")
		p10RunGit(t, repo, "checkout", "main")
		p10WriteFile(t, repo, "a.go", "package p10auto\n\nfunc Value() int { return 99 }\n")
		if _, err := advSvc.PublishFeatureBranch(ctx, orchestrator.PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Branch:        "main",
			Commit:        true,
			Push:          true,
			RunChecks:     true,
			Remote:        "origin",
		}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "protected") {
			t.Fatalf("F-009 VIOLATION: target branch main in advisory mode must be rejected, got: %v", err)
		}

		if bareAfterAdv := p10RunGit(t, bareDir, "show-ref"); strings.Contains(bareAfterAdv, "refs/heads/main") {
			t.Fatalf("F-009 VIOLATION: refs/heads/main leaked to bare remote in advisory mode:\n%s", bareAfterAdv)
		}
	})

	// 4E real OS confinement boundary verification is promoted to standalone
	// TestPhase10E2E_RealOSConfinementBoundary below so it always runs (including in -short)
	// without executing twice in full mode.
}

// =============================================================================
// Standalone Fast-Lane Native Confinement & Real-TTY Authorization Tests
// (NEVER skipped under -short so Linux/macOS native OS confinement and
//  cross-platform Win32 ConPTY / POSIX PTY authorization run on every PR.)
// =============================================================================

func TestPhase10E2E_RealOSConfinementBoundary(t *testing.T) {
	requireNative := os.Getenv("CROSSVERIFY_REQUIRE_NATIVE_CONFINEMENT") == "1"
	failOrSkip := func(format string, args ...any) {
		t.Helper()
		if requireNative {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}

	var realWrapper []string
	switch runtime.GOOS {
	case "linux":
		bwrapPath, lookErr := exec.LookPath("bwrap")
		if lookErr != nil {
			failOrSkip("bwrap unavailable on this Linux host; portable wrapper invocation covered in 4B-4D")
		}
		probe := exec.Command(bwrapPath, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--", "/bin/true")
		if out, perr := probe.CombinedOutput(); perr != nil {
			failOrSkip("bwrap userns confinement unavailable in this environment (%v: %s); portable wrapper invocation covered in 4B-4D", perr, strings.TrimSpace(string(out)))
		}
		realWrapper = []string{
			bwrapPath,
			"--ro-bind", "/", "/",
			"--dev", "/dev",
			"--proc", "/proc",
			"--bind", "{staging_dir}", "{staging_dir}",
			"--bind", "{staging_tmp}", "{staging_tmp}",
			"--chdir", "{staging_dir}",
			"--setenv", "GOCACHE", "{staging_tmp}/gocache",
			"--setenv", "TMPDIR", "{staging_tmp}",
			"--unshare-net",
			"--",
		}
	case "darwin":
		sbExecPath := "/usr/bin/sandbox-exec"
		if _, statErr := os.Stat(sbExecPath); statErr != nil {
			failOrSkip("/usr/bin/sandbox-exec unavailable on this macOS host; portable wrapper invocation covered in 4B-4D")
		}
		probe := exec.Command(sbExecPath, "-p", "(version 1)(allow default)(deny file-write*)", "/usr/bin/true")
		if out, perr := probe.CombinedOutput(); perr != nil {
			failOrSkip("sandbox-exec unavailable in this macOS environment (%v: %s); portable wrapper invocation covered in 4B-4D", perr, strings.TrimSpace(string(out)))
		}
		scriptDir := t.TempDir()
		scriptPath := filepath.Join(scriptDir, "real_macos_sandbox.sh")
		scriptBody := "#!/bin/sh\n" +
			"set -eu\n" +
			"staging_dir=\"$(cd \"${1:?missing staging_dir}\" && pwd -P)\"\n" +
			"staging_tmp=\"$(cd \"${2:?missing staging_tmp}\" && pwd -P)\"\n" +
			"shift 2\n" +
			"export TMPDIR=\"$staging_tmp\"\n" +
			"export GOCACHE=\"$staging_tmp/gocache\"\n" +
			"mkdir -p \"$GOCACHE\"\n" +
			"cd \"$staging_dir\"\n" +
			"sbpl=\"(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (subpath \\\"${staging_dir}\\\") (subpath \\\"${staging_tmp}\\\") (subpath \\\"/dev\\\"))\"\n" +
			"exec /usr/bin/sandbox-exec -p \"$sbpl\" \"$@\"\n"
		if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
			t.Fatalf("write macOS sandbox-exec wrapper: %v", err)
		}
		realWrapper = []string{"/bin/sh", scriptPath, "{staging_dir}", "{staging_tmp}"}
	case "windows":
		t.Skipf("OS confinement boundary test applies to Linux/macOS")
	default:
		t.Skipf("real OS confinement wrapper (bwrap/sandbox-exec) not native on %s/%s; portable wrapper invocation covered in 4B-4D", runtime.GOOS, runtime.GOARCH)
	}

	p10IsolateEnv(t)
	ctx := context.Background()

	outsideDir := t.TempDir()
	escapeSentinel := filepath.Join(outsideDir, "escaped.txt")

	repo := p10InitGoRepo(t, "feat/p10-auto", map[string]string{
		"go.mod":    "module example.com/p10auto\n\ngo 1.24\n",
		"a.go":      "package p10auto\n\nfunc Value() int { return 1 }\n",
		"a_test.go": "package p10auto\n\nimport \"testing\"\n\nfunc TestValue(t *testing.T) {\n\tif Value() <= 0 { t.Fatal(\"must be positive\") }\n}\n",
	})
	canonRepo, _, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	p10WriteFile(t, repo, "a.go", "package p10auto\n\nfunc Value() int { return 7 }\n")

	confCfg := config.DefaultConfig()
	confCfg.GitPolicy = config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		ProtectedBranches:         config.DefaultProtectedBranches(),
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	}
	confCfg.Autonomy.ExecSandboxWrapper = realWrapper
	confCfg.Autonomy.AllowUnconfinedTestSubprocesses = false
	confCfg.Projects[canonRepo] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"escape_probe": {
				Cmd:            []string{"/bin/sh", "-c", fmt.Sprintf("echo escaped > %q", escapeSentinel)},
				TimeoutSeconds: 30,
				ExecutionSafe:  true,
			},
			"go_test": {
				Cmd:            []string{"go", "test", "./..."},
				TimeoutSeconds: 90,
				ExecutionSafe:  true,
			},
		},
	}
	confSvc, _ := p10NewService(t, confCfg, t.TempDir())

	// 1. OS confinement boundary (INV-6) MUST block writing outside {staging_dir}/{staging_tmp}.
	if _, err := confSvc.ValidateProspectiveTree(ctx, orchestrator.ValidateProspectiveTreeRequest{
		WorkspacePath:    repo,
		Paths:            []string{"a.go"},
		VerifyCommandIDs: []string{"escape_probe"},
	}); err == nil {
		t.Fatalf("OS confinement failure: escape_probe unexpectedly succeeded writing outside staging!")
	}
	if _, statErr := os.Stat(escapeSentinel); !os.IsNotExist(statErr) {
		t.Fatalf("OS confinement breach: escape sentinel %q was created outside staging!", escapeSentinel)
	}

	// 2. Complete a real PublishFeatureBranch (Commit=true, RunChecks=true) through the exact same
	//    real OS confinement wrapper and verify the confined receipt, commit tree, and PublicationRecord!
	pubRes, err := confSvc.PublishFeatureBranch(ctx, orchestrator.PublishFeatureBranchRequest{
		WorkspacePath:    repo,
		Commit:           true,
		RunChecks:        true,
		Paths:            []string{"a.go"},
		VerifyCommandIDs: []string{"go_test"},
		CommitMessage:    "feat: real OS-confined publication",
	})
	if err != nil {
		t.Fatalf("real OS-confined PublishFeatureBranch failed: %v", err)
	}
	if pubRes == nil || !pubRes.Committed || pubRes.ValidationReceipt == nil || pubRes.Record == nil {
		t.Fatalf("expected committed result with confined receipt and publication record, got %+v", pubRes)
	}
	if !pubRes.ValidationReceipt.Confined || pubRes.ValidationReceipt.ConfinementMode != types.PublicationConfinementSandboxWrapper {
		t.Fatalf("expected confined sandbox-wrapper receipt from real OS sandbox, got %+v", pubRes.ValidationReceipt)
	}
	committedTree := strings.TrimSpace(p10RunGit(t, repo, "rev-parse", "--verify", pubRes.CommitSHA+"^{tree}"))
	if committedTree != pubRes.ValidationReceipt.ProspectiveTreeSHA {
		t.Fatalf("committed tree %s != confined receipt ProspectiveTreeSHA %s", committedTree, pubRes.ValidationReceipt.ProspectiveTreeSHA)
	}
	if pubRes.Record.ValidationReceiptID != pubRes.ValidationReceipt.ReceiptID ||
		pubRes.Record.ValidationReceiptDigest != pubRes.ValidationReceipt.RecordDigest {
		t.Fatalf("PublicationRecord does not reference confined receipt: rec=%+v receipt=%+v", pubRes.Record, pubRes.ValidationReceipt)
	}
}

func TestPhase10E2E_RealTerminalAuthorizeGrant(t *testing.T) {
	p10IsolateEnv(t)
	ctx := context.Background()

	repo := p10InitGoRepo(t, "feat/tty-authorize", map[string]string{
		"go.mod":  "module example.com/p10ttyauth\n\ngo 1.24\n",
		"main.go": "package main\n\nfunc main() {}\n",
	})
	sessDir := p10CanonDir(t, filepath.Join(t.TempDir(), "sessions"))
	cfgDir := p10CanonDir(t, t.TempDir())
	cfgPath := filepath.Join(cfgDir, "config.yaml")

	if err := config.Save(cfgPath, &config.RawConfig{
		Defaults:  config.DefaultConfig().Defaults,
		GitPolicy: config.DefaultFreshGitPolicy(),
		Autonomy:  config.AutonomyConfig{Mode: config.AutonomyModeCollaborative},
	}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	var initOut, initErr bytes.Buffer
	if code := cli.Run(ctx, []string{"init", "--workspace", repo, "--config", cfgPath}, strings.NewReader(""), &initOut, &initErr); code != 0 {
		t.Fatalf("init --workspace failed: code=%d out=%q err=%q", code, initOut.String(), initErr.String())
	}

	const objective = "Add discount validation and boundary tests"
	authCode, authTermOut, authStdoutJSON := p10RunCLIInRealTTY(
		t,
		[]string{
			"authorize",
			"--workspace", repo,
			"--objective", objective,
			"--sessions-dir", sessDir,
			"--config", cfgPath,
			"--json",
		},
		repo,
		nil,
		[]terminalStep{{WaitFor: `Type "AUTHORIZE"`, Input: "AUTHORIZE"}},
	)
	if authCode != 0 {
		t.Fatalf("TTY authorize failed: code=%d termOut:\n%s", authCode, authTermOut)
	}
	var authResp struct {
		ObjectiveGrantID string `json:"objective_grant_id"`
		TaskAuditID      string `json:"task_audit_id"`
		IssuedBy         string `json:"issued_by"`
		HostFormat       string `json:"host_format"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(authStdoutJSON), &authResp); err != nil {
		t.Fatalf("decode authorize JSON: %v\nraw:\n%s", err, string(authStdoutJSON))
	}
	if !strings.HasPrefix(authResp.ObjectiveGrantID, "objg_") ||
		!strings.HasPrefix(authResp.TaskAuditID, "aud_obj_") ||
		authResp.IssuedBy != "operator_tty" ||
		authResp.HostFormat != "tty" {
		t.Fatalf("unexpected authorize response: %+v", authResp)
	}

	leaseStore := session.NewExecutionLeaseStore(sessDir)
	persistedGrant, err := leaseStore.LoadObjectiveGrantArtifactFree(authResp.ObjectiveGrantID)
	if err != nil || !session.VerifyObjectiveGrantDigest(persistedGrant) {
		t.Fatalf("persisted grant invalid: grant=%+v err=%v", persistedGrant, err)
	}
	if persistedGrant.ObjectiveSummary != objective ||
		persistedGrant.DefaultAuditID != authResp.TaskAuditID ||
		persistedGrant.IssuedBy != "operator_tty" ||
		persistedGrant.HostFormat != "tty" {
		t.Fatalf("persisted grant fields mismatch: %+v", persistedGrant)
	}
	bootStore := session.NewStoreLazy(sessDir)
	bootSess, err := bootStore.LoadArtifactFree(authResp.TaskAuditID)
	if err != nil {
		t.Fatalf("load bootstrapped container audit %s: %v", authResp.TaskAuditID, err)
	}
	if bootSess.LatestVerdict != types.VerdictFail || bootSess.PassBinding != nil || bootSess.HumanApproval != nil {
		t.Fatalf("INV-1 VIOLATION: bootstrapped aud_obj_* must be non-passing (VerdictFail, PassBinding=nil), got %+v", bootSess)
	}
}
