package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/hook"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func runPhase10Git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

var (
	phase10GoGitSeedOnce sync.Once
	phase10GoGitSeedDir  string
	phase10GoGitSeedErr  error
)

func runPhase10SeedGit(dir string, args ...string) error {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %v in %s failed: %w\n%s", args, dir, err, string(out))
	}
	return nil
}

func ensurePhase10GoGitSeed() (string, error) {
	phase10GoGitSeedOnce.Do(func() {
		dir, err := os.MkdirTemp("", "crossverify-p10pub-seed-*")
		if err != nil {
			phase10GoGitSeedErr = fmt.Errorf("mkdirtemp phase10 seed: %w", err)
			return
		}
		registerSeedTempDir(dir)

		for _, args := range [][]string{
			{"init", "-b", "main"},
			{"config", "user.name", "CrossVerify Test"},
			{"config", "user.email", "test@crossverify.local"},
			{"config", "commit.gpgsign", "false"},
			{"config", "gc.auto", "0"},
			{"config", "maintenance.auto", "false"},
		} {
			if err := runPhase10SeedGit(dir, args...); err != nil {
				phase10GoGitSeedErr = err
				return
			}
		}

		seedFiles := []struct {
			rel     string
			content string
		}{
			{"go.mod", "module example.com/p10pub\n\ngo 1.22\n"},
			{"helper.go", "package p10pub\n\nfunc Value() int { return 1 }\n"},
			{"app.go", "package p10pub\n\nfunc Compute() int { return Value() }\n"},
			{"app_test.go", "package p10pub\n\nimport \"testing\"\n\nfunc TestCompute(t *testing.T) {\n\tif got := Compute(); got != 1 {\n\t\tt.Fatalf(\"got %d, want 1\", got)\n\t}\n}\n"},
		}
		for _, f := range seedFiles {
			full := filepath.Join(dir, filepath.FromSlash(f.rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				phase10GoGitSeedErr = fmt.Errorf("mkdir %s: %w", full, err)
				return
			}
			if err := os.WriteFile(full, []byte(f.content), 0o644); err != nil {
				phase10GoGitSeedErr = fmt.Errorf("write %s: %w", full, err)
				return
			}
		}

		if err := runPhase10SeedGit(dir, "add", "."); err != nil {
			phase10GoGitSeedErr = err
			return
		}
		if err := runPhase10SeedGit(dir, "-c", "gc.auto=0", "-c", "maintenance.auto=false", "commit", "-m", "initial commit"); err != nil {
			phase10GoGitSeedErr = err
			return
		}
		phase10GoGitSeedDir = dir
	})
	return phase10GoGitSeedDir, phase10GoGitSeedErr
}

func initPhase10GoGitRepo(t *testing.T, branch string) string {
	t.Helper()
	seedDir, err := ensurePhase10GoGitSeed()
	if err != nil {
		t.Fatalf("init phase10 seed git repo: %v", err)
	}
	dir := t.TempDir()
	if err := copyDirTree(seedDir, dir); err != nil {
		t.Fatalf("copy phase10 seed git repo: %v", err)
	}
	branch = strings.TrimSpace(branch)
	if branch != "" && branch != "main" {
		mainRefPath := filepath.Join(dir, ".git", "refs", "heads", "main")
		if mainRef, rerr := os.ReadFile(mainRefPath); rerr == nil && len(bytes.TrimSpace(mainRef)) > 0 {
			targetRefPath := filepath.Join(dir, ".git", "refs", "heads", filepath.FromSlash(branch))
			if err := os.MkdirAll(filepath.Dir(targetRefPath), 0o755); err != nil {
				t.Fatalf("mkdir branch ref %s: %v", branch, err)
			}
			if err := os.WriteFile(targetRefPath, mainRef, 0o644); err != nil {
				t.Fatalf("write branch ref %s: %v", branch, err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o644); err != nil {
				t.Fatalf("write HEAD for branch %s: %v", branch, err)
			}
		} else {
			runPhase10Git(t, dir, "checkout", "-b", branch)
		}
	}
	return dir
}

func writePhase10PubFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func newPhase10TestSandboxWrapper(t *testing.T, markerPath string) []string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		scriptPath := filepath.Join(dir, "pub_wrapper.cmd")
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

	scriptPath := filepath.Join(dir, "pub_wrapper.sh")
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

func TestPhase10HelperVerify(t *testing.T) {
	if os.Getenv("CROSSVERIFY_P10_PUBLISH_HELPER") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if liveWS := os.Getenv("CROSSVERIFY_P10_PUBLISH_LIVE_WS"); liveWS != "" {
		normLive, _ := filepath.EvalSymlinks(liveWS)
		if normLive == "" {
			normLive = filepath.Clean(liveWS)
		}
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if normCWD == "" {
			normCWD = filepath.Clean(cwd)
		}
		if strings.EqualFold(normLive, normCWD) {
			fmt.Fprintf(os.Stderr, "expected materialized staging dir, got live workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	if os.Getenv("NO_PROXY") != "*" {
		fmt.Fprintf(os.Stderr, "expected confined NO_PROXY=*, got %q\n", os.Getenv("NO_PROXY"))
		os.Exit(4)
	}
	goMod, err := os.ReadFile(filepath.Join(cwd, "go.mod"))
	if err != nil || !strings.Contains(string(goMod), "module example.com/p10pub") {
		fmt.Fprintf(os.Stderr, "staged go.mod missing or invalid: err=%v\n", err)
		os.Exit(5)
	}
	for _, name := range []string{"app.go", "helper.go"} {
		raw, rerr := os.ReadFile(filepath.Join(cwd, name))
		if rerr != nil || !strings.Contains(string(raw), "package p10pub") {
			fmt.Fprintf(os.Stderr, "staged %s missing or invalid: err=%v\n", name, rerr)
			os.Exit(6)
		}
	}
	if _, serr := os.Stat(filepath.Join(cwd, ".crossverify_fail_verify")); serr == nil {
		fmt.Fprintln(os.Stderr, "controlled staged failure marker .crossverify_fail_verify present")
		os.Exit(7)
	}
	fmt.Fprintln(os.Stdout, "phase10 publish helper verify ok")
	os.Exit(0)
}

func newPhase10PublishServiceWithCmd(t *testing.T, repo string, gp config.GitPolicyConfig, verifyCmd []string) (*Service, string) {
	t.Helper()
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.GitPolicy = gp
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = false
	cfg.Autonomy.ExecSandboxWrapper = newPhase10TestSandboxWrapper(t, "")
	cfg.Projects = map[string]config.ProjectConfig{
		repo: {
			VerifyCommands: map[string]types.VerifyCommand{
				"go_test": {
					Cmd:            verifyCmd,
					TimeoutSeconds: 60,
					ExecutionSafe:  true,
				},
			},
		},
	}
	svc := New(cfg, store, engine.NewRegistry(), prompts.NewBuilder(""))
	return svc, sessDir
}

func newPhase10PublishService(t *testing.T, repo string, gp config.GitPolicyConfig) (*Service, string) {
	t.Helper()
	return newPhase10PublishServiceWithCmd(t, repo, gp, []string{"go", "test", "./..."})
}

func newPhase10PublishServiceWithHelper(t *testing.T, repo string, gp config.GitPolicyConfig) (*Service, string) {
	t.Helper()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("CROSSVERIFY_P10_PUBLISH_HELPER", "1")
	t.Setenv("CROSSVERIFY_P10_PUBLISH_LIVE_WS", repo)
	existingGoRace := strings.TrimSpace(os.Getenv("GORACE"))
	if !strings.Contains(existingGoRace, "atexit_sleep_ms=") {
		if existingGoRace == "" {
			t.Setenv("GORACE", "atexit_sleep_ms=0")
		} else {
			t.Setenv("GORACE", existingGoRace+" atexit_sleep_ms=0")
		}
	}
	return newPhase10PublishServiceWithCmd(t, repo, gp, []string{exePath, "-test.run", "^TestPhase10HelperVerify$"})
}

func TestPhase10PublishMaterializedTreeValidation_F008(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/f008")
	svc, _ := newPhase10PublishService(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	_, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	// Edit app.go + app_test.go + helper.go so LIVE mixed worktree passes `go test ./...`,
	// but omitting helper.go from the prospective tree breaks compilation!
	writePhase10PubFile(t, repo, "helper.go", "package p10pub\n\nfunc Value() int { return 1 }\nfunc HelperV2() int { return 42 }\n")
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\nfunc Compute() int { return HelperV2() }\n")
	writePhase10PubFile(t, repo, "app_test.go", "package p10pub\n\nimport \"testing\"\n\nfunc TestCompute(t *testing.T) {\n\tif got := Compute(); got != 42 {\n\t\tt.Fatalf(\"got %d, want 42\", got)\n\t}\n}\n")

	// Confirm live worktree passes tests to prove the failure below comes strictly from materialized tree.
	liveTestCmd := exec.Command("go", "test", "./...")
	liveTestCmd.Dir = repo
	if out, err := liveTestCmd.CombinedOutput(); err != nil {
		t.Fatalf("expected live worktree `go test ./...` to pass, got %v\n%s", err, string(out))
	}

	headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))

	// Validate ONLY app.go and app_test.go (omitting helper.go) -> MUST FAIL against materialized tree!
	ctx := context.Background()
	if _, err := svc.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
		WorkspacePath: repo,
		Paths:         []string{"app.go", "app_test.go"},
	}); err == nil {
		t.Fatal("ValidateProspectiveTree MUST fail when live-worktree dependency helper.go is omitted from prospective tree")
	}

	// Receipt MUST NOT exist after failed validation.
	if rec, lerr := svc.PublicationStore().LoadValidationReceiptArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) || rec != nil {
		t.Fatalf("failed validation must not persist receipt: rec=%+v err=%v", rec, lerr)
	}

	// PublishFeatureBranch without valid receipt MUST refuse commit and leave HEAD unchanged.
	if _, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		Paths:         []string{"app.go", "app_test.go"},
	}); err == nil {
		t.Fatal("PublishFeatureBranch MUST refuse commit when no valid materialized-tree receipt exists")
	}
	if headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD")); headAfter != headBefore {
		t.Fatalf("HEAD changed after failed publication: got %s, want %s", headAfter, headBefore)
	}

	// Now validate all 3 files together -> MUST SUCCEED and persist digest-verified receipt.
	receipt, err := svc.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
		WorkspacePath: repo,
		Paths:         []string{"app.go", "app_test.go", "helper.go"},
	})
	if err != nil {
		t.Fatalf("ValidateProspectiveTree with complete paths failed: %v", err)
	}
	if receipt.BaseHeadSHA != headBefore || receipt.ProspectiveTreeSHA == "" || receipt.ExitCodes["go_test"] != 0 {
		t.Fatalf("unexpected validation receipt: %+v", receipt)
	}

	// Mutate app.go AFTER receipt was minted -> PublishFeatureBranch MUST fail closed on tree mismatch!
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\nfunc Compute() int { return HelperV2() + 0 }\n")
	if _, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		Paths:         []string{"app.go", "app_test.go", "helper.go"},
	}); err == nil || !strings.Contains(err.Error(), "diverged from validated receipt") {
		t.Fatalf("expected tree divergence error after post-receipt edit, got: %v", err)
	}

	// Restore exact validated content -> PublishFeatureBranch MUST commit exact ProspectiveTreeSHA.
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\nfunc Compute() int { return HelperV2() }\n")
	res, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		CommitMessage: "feat: verified materialized publish",
		Paths:         []string{"app.go", "app_test.go", "helper.go"},
	})
	if err != nil {
		t.Fatalf("PublishFeatureBranch with matching receipt failed: %v", err)
	}
	if !res.Committed || res.Pushed || res.ProspectiveTreeSHA != receipt.ProspectiveTreeSHA {
		t.Fatalf("unexpected publish result: %+v", res)
	}
	if headTree := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD^{tree}")); headTree != receipt.ProspectiveTreeSHA {
		t.Fatalf("committed HEAD^{tree} = %s, want %s", headTree, receipt.ProspectiveTreeSHA)
	}
}

func TestPhase10PublishStrictIsolatedIndexGate_F017(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/f017")
	svc, sessDir := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeStrict,
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	})

	// Modify and stage BOTH app.go and helper.go in the default live index so a PASS covers BOTH files.
	writePhase10PubFile(t, repo, "helper.go", "package p10pub\n\nfunc Value() int { return 1 }\nfunc Extra() int { return 2 }\n")
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// audited comment\nfunc Compute() int { return Value() }\n")
	runPhase10Git(t, repo, "add", "helper.go", "app.go")

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	now := time.Now().UTC().Round(0)
	sess := &persistence.Session{
		AuditID:       "aud_p10_strict_f017",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sess, &gc, gate.CurrentPolicyVersion, "ev_digest_f017", now)
	if err := svc.store.Save(sess); err != nil {
		t.Fatalf("save PASS session: %v", err)
	}

	// Prove the DEFAULT live index DOES match the PASS binding.
	if ok, reason := hook.CheckWorkspacePass(sessDir, repo, now); !ok {
		t.Fatalf("expected default live index to match PASS binding, denied: %s", reason)
	}

	headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "refs/heads/feat/f017"))

	testAuth := func(req PublishDeliveryCheckRequest) PublishDeliveryCheckResult {
		action := hook.DeliveryCommit
		if req.Action == "push" {
			action = hook.DeliveryPush
		}
		dreq := hook.DeliveryRequest{
			Action:           action,
			WorkDir:          req.WorkDir,
			GitDir:           req.GitDir,
			WorkTree:         req.WorkTree,
			IndexFile:        req.IndexFile,
			OverrideToken:    req.OverrideToken,
			PassTTL:          req.PassTTL,
			HumanApprovalTTL: req.HumanApprovalTTL,
			Now:              req.Now,
		}
		if action == hook.DeliveryPush && req.Ref != "" {
			dreq.TargetRefSpecs = []hook.TargetRefSpec{{
				Ref:       req.Ref,
				RemoteRef: req.RemoteRef,
				CommitSHA: req.CommitSHA,
				TreeSHA:   req.TreeSHA,
			}}
		}
		dec := hook.NewAuthorizer(req.SessionsDir).AuthorizeDelivery(dreq)
		return PublishDeliveryCheckResult{Allowed: dec.Allowed, Reason: dec.Reason}
	}

	// Attempt to publish ONLY app.go in strict mode -> isolated index differs from PASS (helper.go unstaged in isolated index!) -> MUST DENY!
	if _, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath:      repo,
		Commit:             true,
		RunChecks:          true,
		Paths:              []string{"app.go"},
		DeliveryAuthorizer: testAuth,
	}); err == nil || !strings.Contains(err.Error(), "blocked by Git policy (strict)") {
		t.Fatalf("F-017: expected strict-mode isolated-index commit block when isolated index differs from live-index PASS, got: %v", err)
	}
	if headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "refs/heads/feat/f017")); headAfter != headBefore {
		t.Fatalf("F-017: refs/heads/feat/f017 mutated on rejected strict publish: got %s, want %s", headAfter, headBefore)
	}

	// Publishing the exact full audited path set (app.go + helper.go) MUST SUCCEED in strict mode.
	res, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath:      repo,
		Commit:             true,
		RunChecks:          true,
		Paths:              []string{"app.go", "helper.go"},
		CommitMessage:      "feat: strict verified publish",
		DeliveryAuthorizer: testAuth,
	})
	if err != nil {
		t.Fatalf("F-017: expected full audited set publish to succeed in strict mode, got: %v", err)
	}
	if !res.Committed {
		t.Fatalf("expected Committed=true, got %+v", res)
	}
}

func TestPhase10PublishLiveIndexReconciliation_F015(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/f015")
	// Add tracked script.sh (100644) and unrelated.go in base commit.
	writePhase10PubFile(t, repo, "script.sh", "#!/bin/sh\necho v1\n")
	writePhase10PubFile(t, repo, "unrelated.go", "package p10pub\n\nconst Unrelated = 1\n")
	runPhase10Git(t, repo, "add", "script.sh", "unrelated.go")
	runPhase10Git(t, repo, "commit", "-m", "add script and unrelated")

	svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	})

	// 1. Modify app.go in live worktree ONLY (unstaged -> liveIndex == baseHead).
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// reconciled edit\nfunc Compute() int { return Value() }\n")
	// 2. Create brand-new untracked file newfile.go (unstaged -> liveIndex == baseHead == absent).
	writePhase10PubFile(t, repo, "newfile.go", "package p10pub\n\nconst NewFile = true\n")
	// 3. Modify and separately stage unrelated.go (NOT included in publication paths).
	writePhase10PubFile(t, repo, "unrelated.go", "package p10pub\n\nconst Unrelated = 2\n")
	runPhase10Git(t, repo, "add", "unrelated.go")
	// 4. Modify script.sh in live worktree AND separately stage executable bit 100755 on script.sh in live index!
	writePhase10PubFile(t, repo, "script.sh", "#!/bin/sh\necho v2\n")
	runPhase10Git(t, repo, "update-index", "--chmod=+x", "script.sh")

	// Verify pre-condition: live index has script.sh at mode 100755.
	stageBefore := runPhase10Git(t, repo, "ls-files", "--stage", "--", "script.sh")
	if !strings.HasPrefix(strings.TrimSpace(stageBefore), "100755 ") {
		t.Fatalf("expected script.sh staged with 100755 before publish, got %q", stageBefore)
	}

	res, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		RunChecks:     true,
		Paths:         []string{"app.go", "newfile.go", "script.sh"},
		CommitMessage: "feat: test F-015 live index reconciliation",
	})
	if err != nil {
		t.Fatalf("PublishFeatureBranch failed: %v", err)
	}

	// Published unstaged files MUST be reconciled; separately chmod-staged script.sh MUST be preserved!
	if !slices.Contains(res.LiveIndexReconciled, "app.go") || !slices.Contains(res.LiveIndexReconciled, "newfile.go") {
		t.Fatalf("expected app.go and newfile.go in LiveIndexReconciled, got %v", res.LiveIndexReconciled)
	}
	if !slices.Contains(res.LiveIndexPreserved, "script.sh") {
		t.Fatalf("expected script.sh in LiveIndexPreserved, got %v", res.LiveIndexPreserved)
	}

	// Zero staged reversal AND zero unstaged diff on reconciled published files!
	for _, cleanPath := range []string{"app.go", "newfile.go"} {
		if diffCached := strings.TrimSpace(runPhase10Git(t, repo, "diff", "--cached", "--", cleanPath)); diffCached != "" {
			t.Fatalf("F-015 staged reversal on %s:\n%s", cleanPath, diffCached)
		}
		if diffWT := strings.TrimSpace(runPhase10Git(t, repo, "diff", "--", cleanPath)); diffWT != "" {
			t.Fatalf("F-015 unexpected worktree diff on %s:\n%s", cleanPath, diffWT)
		}
		if st := strings.TrimSpace(runPhase10Git(t, repo, "status", "--porcelain", "--", cleanPath)); st != "" {
			t.Fatalf("F-015 unexpected git status on %s: %q", cleanPath, st)
		}
	}

	// Separately staged unrelated.go MUST remain staged in live index!
	if unrelatedCached := strings.TrimSpace(runPhase10Git(t, repo, "diff", "--cached", "--name-only", "--", "unrelated.go")); unrelatedCached != "unrelated.go" {
		t.Fatalf("F-015 unrelated staged file was lost: diff --cached --name-only = %q", unrelatedCached)
	}

	// Separately staged executable-bit (100755) on published script.sh MUST remain preserved!
	stageAfter := runPhase10Git(t, repo, "ls-files", "--stage", "--", "script.sh")
	if !strings.HasPrefix(strings.TrimSpace(stageAfter), "100755 ") {
		t.Fatalf("F-015 staged executable bit 100755 on script.sh was clobbered! got %q", stageAfter)
	}
}

func TestPhase10PublishSingleRefPushAndProtectedRef_F009(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/f009")
	bareDir := t.TempDir()
	runPhase10Git(t, bareDir, "init", "--bare")
	runPhase10Git(t, repo, "remote", "add", "origin", bareDir)

	// Enable push.followTags=true AND create a reachable annotated tag v9.9.9.
	runPhase10Git(t, repo, "config", "push.followTags", "true")
	runPhase10Git(t, repo, "tag", "-a", "v9.9.9", "-m", "reachable annotated tag")

	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f009 change\nfunc Compute() int { return Value() }\n")

	// 1. Default opt-out fails closed.
	defaultSvc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode: config.GitPolicyModeProtected,
	})
	if _, err := defaultSvc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		RunChecks:     true,
	}); err == nil || !strings.Contains(err.Error(), "disabled by default") {
		t.Fatalf("expected default opt-out denial, got: %v", err)
	}

	// 2. Enabled single-ref push MUST push ONLY refs/heads/feat/f009 and NOT push tag v9.9.9!
	svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AutoPushFeatureBranches:   true,
		AllowedRemoteNames:        []string{"origin"},
		AllowedBranchPatterns:     []string{"feat/*"},
	})

	// Dry-run first: must NOT commit or push.
	headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
	dryRes, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		Push:          true,
		RunChecks:     true,
		Remote:        "origin",
		DryRun:        true,
	})
	if err != nil {
		t.Fatalf("DryRun failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.Committed || dryRes.Pushed {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if curHead := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD")); curHead != headBefore {
		t.Fatalf("DryRun mutated HEAD: got %s, want %s", curHead, headBefore)
	}

	// Real commit + push.
	res, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		Push:          true,
		RunChecks:     false, // reuse receipt minted during DryRun!
		Remote:        "origin",
		CommitMessage: "feat: single-ref push test",
	})
	if err != nil {
		t.Fatalf("PublishFeatureBranch commit+push failed: %v", err)
	}
	if !res.Committed || !res.Pushed || res.Record == nil || res.DestinationRef != "refs/heads/feat/f009" {
		t.Fatalf("unexpected commit+push result: %+v", res)
	}
	if len(res.Record.RecoveryCommands) < 2 || res.Record.RecoveryCommands[0] != "git reset --soft HEAD~1" {
		t.Fatalf("expected recovery commands on PublicationRecord, got %v", res.Record.RecoveryCommands)
	}

	bareRefs := runPhase10Git(t, bareDir, "show-ref")
	if !strings.Contains(bareRefs, res.Record.CommitSHA+" refs/heads/feat/f009") {
		t.Fatalf("bare remote missing pushed refs/heads/feat/f009 (%s):\n%s", res.Record.CommitSHA, bareRefs)
	}
	if strings.Contains(bareRefs, "v9.9.9") || strings.Contains(bareRefs, "refs/tags/") {
		t.Fatalf("F-009: push.followTags=true leaked annotated tag to remote!\n%s", bareRefs)
	}

	// 3. Local feature branch targeting refs/heads/main MUST fail closed EVEN IN ADVISORY MODE!
	advSvc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeAdvisory,
		AutoCommitFeatureBranches: true,
		AutoPushFeatureBranches:   true,
		AllowedRemoteNames:        []string{"origin"},
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	if _, err := advSvc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Branch:        "main",
		Push:          true,
		Remote:        "origin",
	}); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("F-009: expected protected-ref rejection targeting main even in advisory mode, got: %v", err)
	}
	if bareAfter := runPhase10Git(t, bareDir, "show-ref"); strings.Contains(bareAfter, "refs/heads/main") {
		t.Fatalf("F-009: refs/heads/main was pushed in advisory mode!\n%s", bareAfter)
	}

	// 4. Disallowed remote & disallowed branch fail closed.
	if _, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Branch:        "other/disallowed",
		CreateBranch:  true,
		Push:          true,
		Remote:        "origin",
	}); err == nil || !strings.Contains(err.Error(), "allowed_branch_patterns") {
		t.Fatalf("expected allowed_branch_patterns rejection, got: %v", err)
	}
	if _, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		Remote:        "rogue",
	}); err == nil || !strings.Contains(err.Error(), "allowed_remote_names") {
		t.Fatalf("expected allowed_remote_names rejection, got: %v", err)
	}
}

func snapshotDirTreeForZeroWriteCheck(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			snap[rel] = "dir"
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		snap[rel] = types.SHA256Hex(data)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return snap
}

func diffDirTreeSnapshots(before, after map[string]string) string {
	var diffs []string
	for k, bv := range before {
		av, ok := after[k]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("  removed:  %s (was %s)", k, bv))
		} else if av != bv {
			diffs = append(diffs, fmt.Sprintf("  modified: %s (%s -> %s)", k, bv, av))
		}
	}
	for k, av := range after {
		if _, ok := before[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("  added:    %s (%s)", k, av))
		}
	}
	slices.Sort(diffs)
	return strings.Join(diffs, "\n")
}

func TestPhase10ObservationalZeroSideEffectsAndRejection_F010(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

	repo := initPhase10GoGitRepo(t, "main")

	var providerHits atomic.Int32
	mockProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerHits.Add(1)
		http.Error(w, "observational queries must never call providers", http.StatusInternalServerError)
	}))
	t.Cleanup(mockProvider.Close)

	// Point sessionsDir to a NON-EXISTENT path to prove ZERO directory/file/lock writes!
	parentTmp := t.TempDir()
	freshSessionsDir := filepath.Join(parentTmp, "never_created_sessions")

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mockProvider.URL + "/v1"
	cfg.Magpie.APIKey = "test-key"
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/opus"},
		{Alias: "gpt-5", Family: "openai", Engine: "magpie-api", Model: "openai/gpt-5"},
	}
	lazyStore := session.NewStoreLazy(freshSessionsDir)
	svc := New(cfg, lazyStore, engine.NewRegistry(), prompts.NewBuilder(""))

	wsBefore := snapshotDirTreeForZeroWriteCheck(t, repo)

	ctx := context.Background()
	wsResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionWorkflowStatus,
		WorkspacePath: repo,
	}, nil)
	if err != nil {
		t.Fatalf("Project(workflow_status): %v", err)
	}
	if wsResp.Action != transport.ProjectActionWorkflowStatus || wsResp.WorkflowStatus == nil {
		t.Fatalf("expected populated WorkflowStatus, got %+v", wsResp)
	}

	revResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionReview,
		WorkspacePath: repo,
	}, nil)
	if err != nil {
		t.Fatalf("Project(review): %v", err)
	}
	if revResp.Action != transport.ProjectActionReview || revResp.LocalReview == nil || revResp.LocalReview.Freshness != "NOT_RUN" {
		t.Fatalf("expected NOT_RUN LocalReview, got %+v", revResp)
	}

	if _, err := svc.GetWorkspaceWorkflowStatus(ctx, repo); err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus: %v", err)
	}
	if _, err := svc.GetObservationalLocalReview(ctx, repo); err != nil {
		t.Fatalf("GetObservationalLocalReview: %v", err)
	}

	// Reject use_model=true and deep_mode=true on observational actions cleanly.
	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionReview,
		WorkspacePath: repo,
		UseModel:      true,
	}, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "observational") {
		t.Fatalf("expected observational rejection for review + use_model=true, got: %v", err)
	}
	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionReview,
		WorkspacePath: repo,
		DeepMode:      true,
	}, nil); err == nil {
		t.Fatal("expected rejection for review + deep_mode=true")
	}
	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionWorkflowStatus,
		WorkspacePath: repo,
		UseModel:      true,
	}, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "observational") {
		t.Fatalf("expected observational rejection for workflow_status + use_model=true, got: %v", err)
	}

	// Assert ZERO filesystem writes in sessionsDir or workspace, and ZERO provider HTTP calls!
	if _, statErr := os.Stat(freshSessionsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("F-010 violation: observational queries created sessionsDir %s (statErr=%v)", freshSessionsDir, statErr)
	}
	wsAfter := snapshotDirTreeForZeroWriteCheck(t, repo)
	if !reflect.DeepEqual(wsBefore, wsAfter) {
		t.Fatalf("F-010 violation: observational queries mutated workspace/git state:\n%s", diffDirTreeSnapshots(wsBefore, wsAfter))
	}
	if hits := providerHits.Load(); hits != 0 {
		t.Fatalf("F-010 violation: observational queries made %d provider HTTP calls, want 0", hits)
	}
}

func TestPhase10WorkflowStatusAll11FieldsAnd5Badges_F011(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

	repo := initPhase10GoGitRepo(t, "main")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.GitPolicy = config.DefaultFreshGitPolicy()
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/opus"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5"},
		{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "google/gemini-2.5"},
	}
	svc := New(cfg, store, engine.NewRegistry(), prompts.NewBuilder(""))

	ctx := context.Background()

	// --- State A: Absent state on protected branch `main` ---
	stA, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("State A GetWorkspaceWorkflowStatus: %v", err)
	}
	if stA.WorkspaceHash != wsHash || stA.WorkspacePath != canonWS {
		t.Fatalf("workspace identity mismatch: %+v", stA)
	}
	if stA.CurrentObjective.Status != "none" {
		t.Fatalf("State A CurrentObjective.Status = %q, want none", stA.CurrentObjective.Status)
	}
	if stA.LocalChanges.Branch != "main" || !stA.LocalChanges.Clean || stA.LocalChanges.CanonicalSnapshotID == "" {
		t.Fatalf("State A LocalChanges unexpected: %+v", stA.LocalChanges)
	}
	if stA.ParticipatingModels.HostFamily != "google" || len(stA.ParticipatingModels.ConfiguredExternalModels) != 2 || len(stA.ParticipatingModels.HostCapabilities) != 3 {
		t.Fatalf("State A ParticipatingModels unexpected: %+v", stA.ParticipatingModels)
	}
	if stA.LocalReview.Freshness != "NOT_RUN" || stA.LocalReview.DigestVerified {
		t.Fatalf("State A LocalReview unexpected: %+v", stA.LocalReview)
	}
	if stA.ConfirmedIssues == nil || stA.SuggestedImprovements == nil || stA.Disagreements == nil || stA.TestsExecuted == nil {
		t.Fatalf("State A slice fields must be initialized empty (non-nil) for JSON parity")
	}
	if stA.VerificationStatus.LocalAdvisoryReview != "NOT_RUN" ||
		stA.VerificationStatus.WriteAuthorization != "DENIED" ||
		stA.VerificationStatus.PendingConfirmations != 0 ||
		stA.VerificationStatus.IndependentTaskVerification != "NONE" ||
		stA.VerificationStatus.ProtectedGitDeliveryAuth != "APPROVAL_REQUIRED" {
		t.Fatalf("State A 5 badges mismatch: %+v", stA.VerificationStatus)
	}
	if !stA.GitPublication.IsProtectedBranch || stA.GitPublication.Status != "not_published" {
		t.Fatalf("State A GitPublication mismatch: %+v", stA.GitPublication)
	}

	// Verify exact 11 JSON top-level status fields exist.
	rawA, err := json.Marshal(stA)
	if err != nil {
		t.Fatalf("marshal stA: %v", err)
	}
	var objA map[string]any
	if err := json.Unmarshal(rawA, &objA); err != nil {
		t.Fatalf("unmarshal stA: %v", err)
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
		if _, ok := objA[field]; !ok {
			t.Fatalf("WorkspaceWorkflowStatus JSON missing required field %q", field)
		}
	}

	// --- State B: Feature branch + active grant + workspace-scoped write grant + FRESH local review + tasks ---
	runPhase10Git(t, repo, "checkout", "-b", "feat/status-check")
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// feature edit\nfunc Compute() int { return Value() }\n")

	cfg.Autonomy.AuthorizedWorkspaces = []config.WorkspaceWriteGrant{
		{
			WorkspacePath:     canonWS,
			WorkspaceHash:     wsHash,
			AllowedScopePaths: []string{"app.go", "internal/**"},
		},
	}

	now := time.Now().UTC().Round(0)
	grant, err := svc.ExecutionLeaseStore().SaveObjectiveGrant(&types.ObjectiveGrantRecord{
		WorkspaceHash:     wsHash,
		WorkspacePath:     canonWS,
		ObjectiveSummary:  "Implement feature status badges",
		AllowedScopePaths: []string{"app.go"},
		IssuedBy:          "operator_tty",
		HostFormat:        "tty",
		IssuedAt:          now,
		ExpiresAt:         now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("SaveObjectiveGrant: %v", err)
	}

	// Collect current canonical snapshot ID and persist a FRESH, digest-verified AutoReviewReport.
	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	liveSnap, err := CollectLocalReviewSnapshot(ctx, sb, nil, config.DefaultAutoReviewMaxDiffBytes)
	if err != nil {
		t.Fatalf("CollectLocalReviewSnapshot: %v", err)
	}
	tok, _, claimed, _, err := svc.AutoReviewStore().ClaimPendingReview(wsHash, canonWS, liveSnap.CanonicalSnapshotID, os.Getpid(), time.Minute, now)
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview: claimed=%v err=%v", claimed, err)
	}
	if _, _, err := svc.AutoReviewStore().CompleteClaim(wsHash, tok, &types.AutoReviewReport{
		WorkspaceHash:    wsHash,
		WorkspacePath:    canonWS,
		SnapshotID:       liveSnap.CanonicalSnapshotID,
		Status:           "completed",
		ReasoningStatus:  types.ReasoningStatusMultiModel,
		ModelsUsed:       []string{"claude-opus", "codex-gpt"},
		ProviderFamilies: []string{"anthropic", "openai"},
		ConfirmedIssues: []types.AutoReviewFinding{
			{ID: "AR-1", Severity: "HIGH", Title: "Missing nil guard", FilePath: "app.go", Line: 4, Grounded: true},
		},
		SuggestedImprovements: []types.AutoReviewFinding{
			{ID: "IMP-1", Category: "valuable_improvement", Title: "Add benchmark", Description: "Benchmark Compute"},
		},
		Disagreements: []types.AutoReviewDisagreement{
			{Topic: "Caching strategy", Positions: map[string]string{"claude-opus": "in-memory", "codex-gpt": "none"}, PrimaryResolution: "Keep stateless"},
		},
		CreatedAt: now,
	}, now); err != nil {
		t.Fatalf("CompleteClaim: %v", err)
	}
	if err := svc.AutoReviewStore().ReleaseClaim(wsHash, tok, false, now); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}

	// Seed an audit + collab state with 1 IMPLEMENTED task and 1 AWAITING_CONFIRMATION task.
	if err := store.BootstrapObjectiveAudit(grant.DefaultAuditID, canonWS, grant.ObjectiveSummary, now); err != nil {
		t.Fatalf("BootstrapObjectiveAudit: %v", err)
	}
	if _, err := svc.collabStore.UpdateTx(grant.DefaultAuditID, func(cs *persistence.CollabState) error {
		cs.Tasks = []types.ImprovementTask{
			{
				ID:       "tsk_impl",
				AuditID:  grant.DefaultAuditID,
				Revision: 2,
				Title:    "Implemented repair",
				Status:   types.TaskImplemented,
				ActiveExecution: &types.TaskExecutionAttempt{
					AttemptID: "att_1",
					Status:    types.TaskExecPromoted,
					CommandResults: []types.ExecutedCommandResult{
						{CommandID: "go_test", Status: "executed", ExitCode: 0},
					},
					UpdatedAt: now,
				},
			},
			{
				ID:       "tsk_confirm",
				AuditID:  grant.DefaultAuditID,
				Revision: 1,
				Title:    "Consequential delete",
				Status:   types.TaskInProgress,
				ActiveExecution: &types.TaskExecutionAttempt{
					AttemptID:            "att_2",
					Status:               types.TaskExecAwaitingConfirmation,
					ConfirmationRequired: true,
					UpdatedAt:            now,
				},
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed collab tasks: %v", err)
	}

	stB, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("State B GetWorkspaceWorkflowStatus: %v", err)
	}
	mcpRespB, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionWorkflowStatus,
		WorkspacePath: repo,
	}, nil)
	if err != nil {
		t.Fatalf("State B Project(workflow_status): %v", err)
	}

	// Verify CLI/Service vs MCP workflow_status field-for-field parity (ignoring GeneratedAt second tick).
	stBComp := *stB
	mcpComp := *mcpRespB.WorkflowStatus
	stBComp.GeneratedAt = time.Time{}
	mcpComp.GeneratedAt = time.Time{}
	if !reflect.DeepEqual(stBComp, mcpComp) {
		t.Fatalf("State B Service vs MCP workflow_status mismatch:\n svc: %+v\n mcp: %+v", stBComp, mcpComp)
	}

	if stB.CurrentObjective.Status != "active" || stB.CurrentObjective.GrantID != grant.GrantID {
		t.Fatalf("State B CurrentObjective unexpected: %+v", stB.CurrentObjective)
	}
	if stB.LocalReview.Freshness != "FRESH" || !stB.LocalReview.DigestVerified {
		t.Fatalf("State B LocalReview expected FRESH+DigestVerified, got %+v", stB.LocalReview)
	}
	if len(stB.ConfirmedIssues) != 1 || stB.ConfirmedIssues[0].Source != "local_review" || stB.ConfirmedIssues[0].ID != "AR-1" {
		t.Fatalf("State B ConfirmedIssues unexpected: %+v", stB.ConfirmedIssues)
	}
	if len(stB.SuggestedImprovements) != 1 || stB.SuggestedImprovements[0].ID != "IMP-1" {
		t.Fatalf("State B SuggestedImprovements unexpected: %+v", stB.SuggestedImprovements)
	}
	if len(stB.Disagreements) != 1 || stB.Disagreements[0].Topic != "Caching strategy" {
		t.Fatalf("State B Disagreements unexpected: %+v", stB.Disagreements)
	}
	if len(stB.TestsExecuted) != 1 || !stB.TestsExecuted[0].Passed || stB.TestsExecuted[0].Freshness != "FRESH" {
		t.Fatalf("State B TestsExecuted unexpected: %+v", stB.TestsExecuted)
	}
	if stB.RepairsCompleted.Total != 2 || stB.RepairsCompleted.Implemented != 1 || stB.RepairsCompleted.AwaitingConfirmation != 1 {
		t.Fatalf("State B RepairsCompleted unexpected: %+v", stB.RepairsCompleted)
	}
	if stB.VerificationStatus.LocalAdvisoryReview != "FRESH_ISSUES_FOUND" ||
		stB.VerificationStatus.WriteAuthorization != "WORKSPACE_SCOPED_GRANT" ||
		!slices.Equal(stB.VerificationStatus.WriteScopePaths, []string{"app.go", "internal/**"}) ||
		stB.VerificationStatus.PendingConfirmations != 1 ||
		!slices.Equal(stB.VerificationStatus.PendingConfirmationTaskIDs, []string{"tsk_confirm"}) ||
		stB.VerificationStatus.IndependentTaskVerification != "IMPLEMENTED_PENDING_VERIFY" ||
		stB.VerificationStatus.ProtectedGitDeliveryAuth != "NOT_REQUIRED_FEATURE_BRANCH" {
		t.Fatalf("State B 5 badges unexpected: %+v", stB.VerificationStatus)
	}

	// --- State C: Live edit makes local review STALE + REGRESSED task precedence + tampered digest -> DEGRADED ---
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// stale trigger edit\nfunc Compute() int { return Value() }\n")
	if _, err := svc.collabStore.UpdateTx(grant.DefaultAuditID, func(cs *persistence.CollabState) error {
		cs.Tasks[0].Status = types.TaskRegressed
		return nil
	}); err != nil {
		t.Fatalf("mark task regressed: %v", err)
	}

	stC, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("State C GetWorkspaceWorkflowStatus: %v", err)
	}
	if stC.LocalReview.Freshness != "STALE" || stC.VerificationStatus.LocalAdvisoryReview != "STALE" {
		t.Fatalf("State C expected STALE local review, got view=%+v badge=%+v", stC.LocalReview, stC.VerificationStatus)
	}
	if len(stC.ConfirmedIssues) != 0 {
		t.Fatalf("State C stale local review issues must not be surfaced as fresh confirmed issues: %+v", stC.ConfirmedIssues)
	}
	if stC.VerificationStatus.IndependentTaskVerification != "REGRESSED" {
		t.Fatalf("State C IndependentTaskVerification = %q, want REGRESSED", stC.VerificationStatus.IndependentTaskVerification)
	}

	// Tamper with persisted AutoReviewReport digest -> DigestVerified MUST be false and badge MUST be DEGRADED!
	statePath, err := svc.AutoReviewStore().StatePath(wsHash)
	if err != nil {
		t.Fatalf("StatePath: %v", err)
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("ReadFile state: %v", err)
	}
	tampered := strings.Replace(string(rawState), "Missing nil guard", "Tampered issue title", 1)
	if err := os.WriteFile(statePath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile tampered state: %v", err)
	}
	stTampered, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(tampered): %v", err)
	}
	if stTampered.LocalReview.DigestVerified {
		t.Fatal("expected DigestVerified=false for tampered AutoReviewReport")
	}
	if stTampered.VerificationStatus.LocalAdvisoryReview != "DEGRADED" {
		t.Fatalf("tampered AutoReviewReport badge = %q, want DEGRADED", stTampered.VerificationStatus.LocalAdvisoryReview)
	}

	// Verify AUTHORIZED_PASS on protected branch `main` with valid clean-tree PassBinding (strictly artifact-free).
	runPhase10Git(t, repo, "checkout", "--", "app.go")
	runPhase10Git(t, repo, "checkout", "main")
	gcMain := sb.CollectTrustedGitContext(ctx, "", types.DeliveryPreCommit)
	passSess := &persistence.Session{
		AuditID:       "aud_p10_main_pass",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: canonWS,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(passSess, &gcMain, gate.CurrentPolicyVersion, "ev_main_pass", now)
	if err := store.Save(passSess); err != nil {
		t.Fatalf("save main PASS session: %v", err)
	}
	stMainPass, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(main PASS): %v", err)
	}
	if stMainPass.VerificationStatus.ProtectedGitDeliveryAuth != "AUTHORIZED_PASS" {
		t.Fatalf("ProtectedGitDeliveryAuth on clean main with valid PASS = %q, want AUTHORIZED_PASS", stMainPass.VerificationStatus.ProtectedGitDeliveryAuth)
	}
}

func TestPhase10PublishPushOnlyValidationAndTreeBinding_Batch3_F001(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/push-only-f001")
	bareDir := t.TempDir()
	runPhase10Git(t, bareDir, "init", "--bare")
	runPhase10Git(t, repo, "remote", "add", "origin", bareDir)

	_, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	svc, _ := newPhase10PublishService(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AutoPushFeatureBranches:   true,
		AllowedRemoteNames:        []string{"origin"},
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	ctx := context.Background()
	curHead := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
	headTree := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD^{tree}"))

	// (c) Push-only without receipt and RunChecks=false MUST fail BEFORE pushing!
	if _, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		Remote:        "origin",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "validation receipt") {
		t.Fatalf("expected missing receipt rejection for push-only, got: %v", err)
	}
	if refs := strings.TrimSpace(runPhase10Git(t, bareDir, "for-each-ref")); refs != "" {
		t.Fatalf("bare remote must remain empty when push-only receipt is missing, got:\n%s", refs)
	}

	// (a) Push-only with RunChecks=true succeeds even when live worktree has broken/uncompilable dirty edits!
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\nTHIS IS A WORKTREE SYNTAX ERROR\n")
	resRunChecks, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		RunChecks:     true,
		Remote:        "origin",
	})
	if err != nil {
		t.Fatalf("push-only with RunChecks=true must validate committed HEAD^{tree} cleanly ignoring dirty worktree, got: %v", err)
	}
	if resRunChecks.Committed || !resRunChecks.Pushed || resRunChecks.CommitSHA != curHead || resRunChecks.TreeSHA != headTree {
		t.Fatalf("unexpected push-only RunChecks result: %+v", resRunChecks)
	}
	if resRunChecks.ValidationReceipt == nil ||
		!resRunChecks.ValidationReceipt.Confined ||
		resRunChecks.ValidationReceipt.ConfinementMode != types.PublicationConfinementSandboxWrapper ||
		resRunChecks.ValidationReceipt.BaseHeadSHA != curHead ||
		resRunChecks.ValidationReceipt.ProspectiveTreeSHA != headTree {
		t.Fatalf("unexpected push-only confined receipt: %+v", resRunChecks.ValidationReceipt)
	}
	if resRunChecks.Record == nil ||
		resRunChecks.Record.ValidationReceiptID != resRunChecks.ValidationReceipt.ReceiptID ||
		resRunChecks.Record.ValidationReceiptDigest != resRunChecks.ValidationReceipt.RecordDigest {
		t.Fatalf("push-only PublicationRecord must bind verified receipt ID & digest: rec=%+v receipt=%+v", resRunChecks.Record, resRunChecks.ValidationReceipt)
	}

	// Verify append-only JSONL PublicationStore also persisted the bound record.
	recs, lerr := svc.PublicationStore().ListPublicationRecordsArtifactFree(wsHash)
	if lerr != nil || len(recs) != 1 || recs[0].ValidationReceiptDigest != resRunChecks.ValidationReceipt.RecordDigest {
		t.Fatalf("ListPublicationRecordsArtifactFree mismatch: recs=%+v err=%v", recs, lerr)
	}

	// Restore clean worktree, commit a new change locally, and test tree mismatch + matching reuse.
	runPhase10Git(t, repo, "checkout", "--", "app.go")
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// second commit\nfunc Compute() int { return Value() }\n")
	runPhase10Git(t, repo, "add", "app.go")
	runPhase10Git(t, repo, "commit", "-m", "second commit")
	newHead := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
	newTree := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD^{tree}"))
	if newTree == headTree {
		t.Fatal("expected new commit tree to differ from initial tree")
	}

	// (d) Push-only with RunChecks=false and mismatched receipt ProspectiveTreeSHA != HEAD^{tree} MUST fail BEFORE pushing!
	if _, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		Remote:        "origin",
	}); err == nil || !strings.Contains(err.Error(), "does not match current HEAD tree") {
		t.Fatalf("expected tree mismatch rejection for push-only with stale receipt, got: %v", err)
	}
	if remoteSHA := strings.TrimSpace(runPhase10Git(t, bareDir, "rev-parse", "refs/heads/feat/push-only-f001")); remoteSHA != curHead {
		t.Fatalf("remote moved on rejected tree-mismatched push: got %s, want %s", remoteSHA, curHead)
	}

	// Mint an expired receipt matching newTree -> MUST also fail BEFORE pushing!
	expiredTime := time.Now().UTC().Add(-2 * time.Hour)
	if _, serr := svc.PublicationStore().SaveValidationReceipt(&types.PublicationValidationReceipt{
		WorkspaceHash:      wsHash,
		WorkspacePath:      repo,
		BaseHeadSHA:        newHead,
		ProspectiveTreeSHA: newTree,
		ValidationCommands: []string{"go_test"},
		ExitCodes:          map[string]int{"go_test": 0},
		Confined:           true,
		ConfinementMode:    types.PublicationConfinementSandboxWrapper,
		ValidatedAt:        expiredTime,
		ExpiresAt:          expiredTime.Add(30 * time.Minute),
	}); serr != nil {
		t.Fatalf("save expired receipt: %v", serr)
	}
	if _, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		Remote:        "origin",
	}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired receipt rejection for push-only, got: %v", err)
	}
	if remoteSHA := strings.TrimSpace(runPhase10Git(t, bareDir, "rev-parse", "refs/heads/feat/push-only-f001")); remoteSHA != curHead {
		t.Fatalf("remote moved on expired receipt push: got %s, want %s", remoteSHA, curHead)
	}

	// (b) Push-only with RunChecks=false reusing a fresh matching confined receipt MUST SUCCEED!
	freshNow := time.Now().UTC().Round(0)
	matchingReceipt, serr := svc.PublicationStore().SaveValidationReceipt(&types.PublicationValidationReceipt{
		WorkspaceHash:      wsHash,
		WorkspacePath:      repo,
		BaseHeadSHA:        curHead, // even if BaseHeadSHA was earlier, ProspectiveTreeSHA == newTree matches HEAD^{tree}!
		ProspectiveTreeSHA: newTree,
		ValidationCommands: []string{"go_test"},
		ExitCodes:          map[string]int{"go_test": 0},
		Confined:           true,
		ConfinementMode:    types.PublicationConfinementSandboxWrapper,
		ValidatedAt:        freshNow,
		ExpiresAt:          freshNow.Add(30 * time.Minute),
	})
	if serr != nil {
		t.Fatalf("save matching receipt: %v", serr)
	}
	resReuse, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		Remote:        "origin",
	})
	if err != nil {
		t.Fatalf("push-only reusing matching confined receipt failed: %v", err)
	}
	if !resReuse.Pushed || resReuse.Committed || resReuse.CommitSHA != newHead || resReuse.TreeSHA != newTree {
		t.Fatalf("unexpected push-only reuse result: %+v", resReuse)
	}
	if resReuse.Record == nil ||
		resReuse.Record.ValidationReceiptID != matchingReceipt.ReceiptID ||
		resReuse.Record.ValidationReceiptDigest != matchingReceipt.RecordDigest {
		t.Fatalf("push-only reuse PublicationRecord missing receipt binding: %+v", resReuse.Record)
	}
	if remoteSHA := strings.TrimSpace(runPhase10Git(t, bareDir, "rev-parse", "refs/heads/feat/push-only-f001")); remoteSHA != newHead {
		t.Fatalf("remote ref mismatch after reuse push: got %s, want %s", remoteSHA, newHead)
	}
}

func TestPhase10PublishMandatorySandboxWrapperConfinement_Batch3_F002(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/f002-confinement")
	bareDir := t.TempDir()
	runPhase10Git(t, bareDir, "init", "--bare")
	runPhase10Git(t, repo, "remote", "add", "origin", bareDir)

	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f002 edit\nfunc Compute() int { return Value() }\n")

	// (b) Even with AllowUnconfinedTestSubprocesses=true, empty ExecSandboxWrapper MUST fail closed
	//     for BOTH ValidateProspectiveTree AND push-only RunChecks=true!
	svcUnconfined, _ := newPhase10PublishService(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AutoPushFeatureBranches:   true,
		AllowedRemoteNames:        []string{"origin"},
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	svcUnconfined.cfg.Autonomy.ExecSandboxWrapper = nil
	svcUnconfined.cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	ctx := context.Background()
	if _, err := svcUnconfined.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
		WorkspacePath: repo,
		Paths:         []string{"app.go"},
	}); err == nil || !strings.Contains(err.Error(), "exec_sandbox_wrapper") {
		t.Fatalf("F-002: expected exec_sandbox_wrapper required error when AllowUnconfinedTestSubprocesses=true, got: %v", err)
	}
	if _, err := svcUnconfined.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Push:          true,
		RunChecks:     true,
		Remote:        "origin",
	}); err == nil || !strings.Contains(err.Error(), "exec_sandbox_wrapper") {
		t.Fatalf("F-002: expected push-only RunChecks refusal without exec_sandbox_wrapper, got: %v", err)
	}
	// Confirm ordinary sandbox.RunVerifyCommandConfined with AllowUnconfined=true is NOT altered.
	sb, err := sandbox.New(repo, svcUnconfined.cfg.Projects[repo].VerifyCommands, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	stageTmp := t.TempDir()
	if res, warns, cerr := sb.RunVerifyCommandConfined(ctx, "go_test", sandbox.ConfinedExecOptions{
		StagingDir:           repo,
		StagingTmpDir:        stageTmp,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
	}); cerr != nil || res.Status != "executed" || res.ExitCode != 0 || len(warns) == 0 {
		t.Fatalf("ordinary RunVerifyCommandConfined(AllowUnconfined=true) must remain unchanged: res=%+v warns=%v err=%v", res, warns, cerr)
	}

	// (a) Confined validation MUST execute THROUGH ExecSandboxWrapper and stamp confined provenance!
	markerPath := filepath.Join(t.TempDir(), "wrapper-marker.txt")
	svcWrapped, _ := newPhase10PublishService(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AutoPushFeatureBranches:   true,
		AllowedRemoteNames:        []string{"origin"},
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	svcWrapped.cfg.Autonomy.ExecSandboxWrapper = newPhase10TestSandboxWrapper(t, markerPath)
	svcWrapped.cfg.Autonomy.AllowUnconfinedTestSubprocesses = false

	receipt, err := svcWrapped.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
		WorkspacePath: repo,
		Paths:         []string{"app.go"},
	})
	if err != nil {
		t.Fatalf("confined ValidateProspectiveTree failed: %v", err)
	}
	if !receipt.Confined || receipt.ConfinementMode != types.PublicationConfinementSandboxWrapper {
		t.Fatalf("expected confined receipt provenance, got: %+v", receipt)
	}
	markerBytes, merr := os.ReadFile(markerPath)
	if merr != nil || !strings.Contains(string(markerBytes), "wrapped:") {
		t.Fatalf("expected sandbox wrapper marker to be written, got err=%v content=%q", merr, string(markerBytes))
	}

	// (c) Unconfined / legacy receipt on disk (even with valid digest!) MUST be rejected for both commit and push!
	valPath, err := svcWrapped.PublicationStore().ValidationReceiptPath(wsHash)
	if err != nil {
		t.Fatalf("ValidationReceiptPath: %v", err)
	}
	headSHA := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
	headTree := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD^{tree}"))
	now := time.Now().UTC().Round(0)
	for _, tc := range []struct {
		name     string
		confined bool
		mode     string
	}{
		{name: "legacy_unconfined", confined: false, mode: ""},
		{name: "wrong_mode", confined: true, mode: "unconfined"},
	} {
		badReceipt := &types.PublicationValidationReceipt{
			SchemaVersion:      types.PublicationValidationSchemaVersion,
			ReceiptID:          "pval_legacy000001",
			WorkspaceHash:      wsHash,
			WorkspacePath:      canonWS,
			BaseHeadSHA:        headSHA,
			ProspectiveTreeSHA: headTree,
			ValidatedPaths:     []string{"app.go"},
			ValidationCommands: []string{"go_test"},
			ExitCodes:          map[string]int{"go_test": 0},
			Confined:           tc.confined,
			ConfinementMode:    tc.mode,
			ValidatedAt:        now,
			ExpiresAt:          now.Add(30 * time.Minute),
		}
		badReceipt.RecordDigest = session.ComputePublicationValidationReceiptDigest(badReceipt)
		raw, merr := json.MarshalIndent(badReceipt, "", "  ")
		if merr != nil {
			t.Fatalf("marshal %s: %v", tc.name, merr)
		}
		if werr := os.WriteFile(valPath, raw, 0o600); werr != nil {
			t.Fatalf("write %s: %v", tc.name, werr)
		}

		if _, cerr := svcWrapped.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			Paths:         []string{"app.go"},
		}); cerr == nil || !errors.Is(cerr, session.ErrInvalidPublicationValidationReceipt) {
			t.Fatalf("%s: expected commit rejection with ErrInvalidPublicationValidationReceipt, got: %v", tc.name, cerr)
		}
		if _, perr := svcWrapped.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Push:          true,
			Remote:        "origin",
		}); perr == nil || !errors.Is(perr, session.ErrInvalidPublicationValidationReceipt) {
			t.Fatalf("%s: expected push rejection with ErrInvalidPublicationValidationReceipt, got: %v", tc.name, perr)
		}
	}
}

func TestPhase10PublishPreVerifiedReconcileAndPostRefFailure_Batch3_F003(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	ctx := context.Background()

	// (a1) Ancestor file conflict in live index (publishing "item/sub.go" when preserved "item" is staged as a file)
	//      MUST fail BEFORE moving HEAD and preserve staged "item" intact!
	t.Run("ancestor_conflict_aborts_before_head_move", func(t *testing.T) {
		repo := initPhase10GoGitRepo(t, "feat/f003-anc")
		svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		})

		// Stage file "item" in live index ONLY (not committed in HEAD).
		writePhase10PubFile(t, repo, "item", "staged file\n")
		runPhase10Git(t, repo, "add", "item")
		stageBefore := strings.TrimSpace(runPhase10Git(t, repo, "ls-files", "--stage", "--", "item"))
		if stageBefore == "" {
			t.Fatal("expected staged file item in live index")
		}
		// Replace worktree "item" with "item/sub.go" WITHOUT unstaging "item" from live index!
		if err := os.Remove(filepath.Join(repo, "item")); err != nil {
			t.Fatalf("remove worktree item: %v", err)
		}
		writePhase10PubFile(t, repo, "item/sub.go", "package sub\n\nconst V = 1\n")

		headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
		_, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			RunChecks:     true,
			Paths:         []string{"item/sub.go"},
		})
		if err == nil || !strings.Contains(err.Error(), "live index reconciliation conflict") {
			t.Fatalf("expected live index reconciliation conflict error, got: %v", err)
		}
		if headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD")); headAfter != headBefore {
			t.Fatalf("HEAD moved despite ancestor conflict: got %s, want %s", headAfter, headBefore)
		}
		if stageAfter := strings.TrimSpace(runPhase10Git(t, repo, "ls-files", "--stage", "--", "item")); stageAfter != stageBefore {
			t.Fatalf("preserved staged entry 'item' was clobbered: got %q, want %q", stageAfter, stageBefore)
		}
		gitDir := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "--absolute-git-dir"))
		if _, statErr := os.Stat(filepath.Join(gitDir, "index.lock")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected .git/index.lock to be released cleanly after ancestor conflict, stat err=%v", statErr)
		}
	})

	// Positive control: replacing tracked dir/kept.go with file dir when BOTH are in Paths
	// removes dir/kept.go before adding dir so reconciliation succeeds cleanly.
	t.Run("non_conflicting_dir_to_file_replacement_succeeds", func(t *testing.T) {
		repo := initPhase10GoGitRepo(t, "feat/f003-replace")
		writePhase10PubFile(t, repo, "dir/kept.go", "package dir\n")
		runPhase10Git(t, repo, "add", "dir/kept.go")
		runPhase10Git(t, repo, "commit", "-m", "add dir/kept.go")

		svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		})
		if err := os.RemoveAll(filepath.Join(repo, "dir")); err != nil {
			t.Fatalf("remove dir: %v", err)
		}
		writePhase10PubFile(t, repo, "dir", "regular file at dir\n")

		res, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			RunChecks:     true,
			Paths:         []string{"dir", "dir/kept.go"},
			CommitMessage: "feat: replace dir/kept.go with file dir",
		})
		if err != nil {
			t.Fatalf("expected dir/kept.go -> dir replacement to succeed when both are published, got: %v", err)
		}
		if !res.Committed || !slices.Contains(res.LiveIndexReconciled, "dir") || !slices.Contains(res.LiveIndexReconciled, "dir/kept.go") {
			t.Fatalf("unexpected reconciliation result: %+v", res)
		}
		if st := strings.TrimSpace(runPhase10Git(t, repo, "status", "--porcelain", "--", "dir", "dir/kept.go")); st != "" {
			t.Fatalf("expected clean reconciled status, got %q", st)
		}
		gitDir := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "--absolute-git-dir"))
		if _, statErr := os.Stat(filepath.Join(gitDir, "index.lock")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected .git/index.lock to be released cleanly after replacement publish, stat err=%v", statErr)
		}
	})

	// (a2) Descendant file conflict in live index (publishing file "dir" when preserved "dir/kept.go" is staged)
	//      MUST fail BEFORE moving HEAD and preserve staged "dir/kept.go" intact!
	t.Run("descendant_conflict_aborts_before_head_move", func(t *testing.T) {
		repo := initPhase10GoGitRepo(t, "feat/f003-desc")
		svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		})

		// Separately stage dir/kept.go in live index (not committed to HEAD).
		writePhase10PubFile(t, repo, "dir/kept.go", "package dir\n")
		runPhase10Git(t, repo, "add", "dir/kept.go")
		stageBefore := strings.TrimSpace(runPhase10Git(t, repo, "ls-files", "--stage", "--", "dir/kept.go"))

		// Replace dir/ with file "dir" in worktree (keeping dir/kept.go staged in live index).
		if err := os.RemoveAll(filepath.Join(repo, "dir")); err != nil {
			t.Fatalf("remove dir: %v", err)
		}
		writePhase10PubFile(t, repo, "dir", "regular file at dir\n")

		headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
		_, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			RunChecks:     true,
			Paths:         []string{"dir"},
		})
		if err == nil || !strings.Contains(err.Error(), "live index reconciliation conflict") {
			t.Fatalf("expected descendant live index reconciliation conflict error, got: %v", err)
		}
		if headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD")); headAfter != headBefore {
			t.Fatalf("HEAD moved despite descendant conflict: got %s, want %s", headAfter, headBefore)
		}
		if stageAfter := strings.TrimSpace(runPhase10Git(t, repo, "ls-files", "--stage", "--", "dir/kept.go")); stageAfter != stageBefore {
			t.Fatalf("preserved staged entry 'dir/kept.go' was clobbered: got %q, want %q", stageAfter, stageBefore)
		}
		gitDir := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "--absolute-git-dir"))
		if _, statErr := os.Stat(filepath.Join(gitDir, "index.lock")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected .git/index.lock to be released cleanly after descendant conflict, stat err=%v", statErr)
		}
	})

	// (b1) Pre-existing .git/index.lock MUST abort BEFORE moving HEAD and preserve the existing lock file.
	t.Run("pre_existing_index_lock_aborts_before_head_move", func(t *testing.T) {
		repo := initPhase10GoGitRepo(t, "feat/f003-prelock")
		_, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		})

		writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f003 pre-existing index.lock test\nfunc Compute() int { return Value() }\n")
		if _, err := svc.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
			WorkspacePath: repo,
			Paths:         []string{"app.go"},
		}); err != nil {
			t.Fatalf("ValidateProspectiveTree: %v", err)
		}

		gitDir := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "--absolute-git-dir"))
		indexLockPath := filepath.Join(gitDir, "index.lock")
		if err := os.WriteFile(indexLockPath, []byte("held-by-other-git"), 0o600); err != nil {
			t.Fatalf("write index.lock: %v", err)
		}
		defer os.Remove(indexLockPath)

		headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
		res, pubErr := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			RunChecks:     false,
			Paths:         []string{"app.go"},
			CommitMessage: "feat: must abort before moving HEAD when index.lock exists",
		})
		if pubErr == nil || !strings.Contains(pubErr.Error(), "acquire Git index lock") {
			t.Fatalf("expected acquire Git index lock error, got: %v", pubErr)
		}
		if res != nil {
			t.Fatalf("expected nil result when aborting before ref advancement, got: %+v", res)
		}
		if headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD")); headAfter != headBefore {
			t.Fatalf("HEAD moved despite pre-existing index.lock: got %s, want %s", headAfter, headBefore)
		}
		gotLockData, rerr := os.ReadFile(indexLockPath)
		if rerr != nil || string(gotLockData) != "held-by-other-git" {
			t.Fatalf("pre-existing index.lock must remain intact: data=%q err=%v", string(gotLockData), rerr)
		}
		if _, lerr := svc.PublicationStore().LoadPublicationRecordArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected no PublicationRecord when pre-lock aborts commit, got err=%v", lerr)
		}
	})

	// (b2) Post-ref index installation failure while holding the real .lock (injected via
	//      publishRenameIndexHook) MUST return non-nil result with Committed=true & CommitSHA,
	//      persist PublicationRecord, clean up .lock, and NEVER suggest `git reset --mixed`!
	t.Run("post_ref_index_install_failure_reports_commit_and_persists_record", func(t *testing.T) {
		repo := initPhase10GoGitRepo(t, "feat/f003-lock")
		_, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: true,
			AllowedBranchPatterns:     []string{"feat/*"},
		})

		writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f003 rename hook failure test\nfunc Compute() int { return Value() }\n")
		receipt, err := svc.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
			WorkspacePath: repo,
			Paths:         []string{"app.go"},
		})
		if err != nil {
			t.Fatalf("ValidateProspectiveTree: %v", err)
		}

		gitDir := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "--absolute-git-dir"))
		if evalGD, eerr := filepath.EvalSymlinks(gitDir); eerr == nil {
			gitDir = filepath.Clean(evalGD)
		}
		liveIndexPath := filepath.Join(gitDir, "index")
		indexLockPath := liveIndexPath + ".lock"
		headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))

		origRename := publishRenameIndexHook
		defer func() { publishRenameIndexHook = origRename }()

		hookCalled := false
		hookLockExisted := false
		hookHeadSHA := ""
		publishRenameIndexHook = func(oldpath, newpath string) error {
			hookCalled = true
			if oldpath != indexLockPath || newpath != liveIndexPath {
				return fmt.Errorf("unexpected rename paths: %q -> %q (want %q -> %q)", oldpath, newpath, indexLockPath, liveIndexPath)
			}
			if _, serr := os.Stat(oldpath); serr == nil {
				hookLockExisted = true
			}
			hookHeadSHA = strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
			return errors.New("injected index rename failure")
		}

		res, pubErr := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			RunChecks:     false,
			Paths:         []string{"app.go"},
			CommitMessage: "feat: commit before index install rename fail",
		})
		if pubErr == nil || !strings.Contains(pubErr.Error(), "injected index rename failure") {
			t.Fatalf("expected injected index rename failure, got: %v", pubErr)
		}
		if !hookCalled || !hookLockExisted {
			t.Fatalf("expected publishRenameIndexHook to run while real .lock existed on disk (called=%v lockExisted=%v)", hookCalled, hookLockExisted)
		}
		if hookHeadSHA == "" || hookHeadSHA == headBefore {
			t.Fatalf("expected HEAD to already have advanced while real .lock was held during install (before=%s hook=%s)", headBefore, hookHeadSHA)
		}
		headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
		if headAfter != hookHeadSHA {
			t.Fatalf("HEAD changed unexpectedly after hook: got %s, want %s", headAfter, hookHeadSHA)
		}
		if res == nil || !res.Committed || res.Pushed || res.CommitSHA != headAfter || res.TreeSHA != receipt.ProspectiveTreeSHA {
			t.Fatalf("expected non-nil partial result reporting committed SHA %s, got: %+v (err=%v)", headAfter, res, pubErr)
		}
		if res.Record == nil || res.Record.CommitSHA != headAfter || !res.Record.Committed || res.Record.Pushed {
			t.Fatalf("expected persisted PublicationRecord on partial result, got: %+v", res.Record)
		}
		if _, statErr := os.Stat(indexLockPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected .git/index.lock to be cleaned up after rename failure, stat err=%v", statErr)
		}
		loadedRec, lerr := svc.PublicationStore().LoadPublicationRecordArtifactFree(wsHash)
		if lerr != nil || loadedRec.CommitSHA != headAfter || loadedRec.Pushed {
			t.Fatalf("LoadPublicationRecordArtifactFree mismatch after index install failure: rec=%+v err=%v", loadedRec, lerr)
		}
		if strings.Contains(strings.ToLower(pubErr.Error()), "--mixed") || strings.Contains(strings.ToLower(res.Message), "--mixed") {
			t.Fatalf("F-003: error/message must NOT suggest --mixed: err=%q msg=%q", pubErr.Error(), res.Message)
		}
		for _, cmd := range append(slices.Clone(res.Record.RecoveryCommands), loadedRec.RecoveryCommands...) {
			if strings.Contains(strings.ToLower(cmd), "--mixed") {
				t.Fatalf("F-003: RecoveryCommands must NOT contain --mixed, got %v", res.Record.RecoveryCommands)
			}
		}
		if !slices.Contains(res.Record.RecoveryCommands, "git reset --soft HEAD~1") {
			t.Fatalf("expected non-clobbering git reset --soft HEAD~1 in RecoveryCommands, got %v", res.Record.RecoveryCommands)
		}
	})

	// (b2) Post-ref push failure AFTER commit succeeds MUST return non-nil result with Committed=true & CommitSHA
	//      AND persist PublicationRecord!
	t.Run("post_ref_push_failure_reports_commit_and_persists_record", func(t *testing.T) {
		repo := initPhase10GoGitRepo(t, "feat/f003-pushfail")
		_, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		missingBareRemote := filepath.Join(t.TempDir(), "does-not-exist.git")
		runPhase10Git(t, repo, "remote", "add", "origin", missingBareRemote)

		svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: true,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		})

		writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f003 push fail test\nfunc Compute() int { return Value() }\n")
		headBefore := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))

		res, pubErr := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Commit:        true,
			Push:          true,
			RunChecks:     true,
			Remote:        "origin",
			Paths:         []string{"app.go"},
			CommitMessage: "feat: commit before push fail",
		})
		if pubErr == nil {
			t.Fatal("expected error when push target remote directory does not exist")
		}
		headAfter := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
		if headAfter == headBefore {
			t.Fatalf("expected HEAD to advance before push failure")
		}
		if res == nil || !res.Committed || res.Pushed || res.CommitSHA != headAfter || res.Record == nil || res.Record.CommitSHA != headAfter {
			t.Fatalf("expected non-nil partial result with Committed=true & CommitSHA=%s, got: %+v", headAfter, res)
		}
		if !slices.Contains(res.LiveIndexReconciled, "app.go") {
			t.Fatalf("expected LiveIndexReconciled to retain reconciled app.go on push failure, got %v", res.LiveIndexReconciled)
		}
		loadedRec, lerr := svc.PublicationStore().LoadPublicationRecordArtifactFree(wsHash)
		if lerr != nil || loadedRec.CommitSHA != headAfter || !loadedRec.Committed || loadedRec.Pushed {
			t.Fatalf("LoadPublicationRecordArtifactFree mismatch after push failure: rec=%+v err=%v", loadedRec, lerr)
		}
	})
}

func TestPhase10WorkflowStatusReceiptFreshnessConservative_Batch3_F006(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

	repo := initPhase10GoGitRepo(t, "feat/f006-freshness")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	svc, sessDir := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	ctx := context.Background()

	findPubValTest := func(st *types.WorkspaceWorkflowStatus) (types.WorkflowTestRecord, bool) {
		for _, r := range st.TestsExecuted {
			if r.Source == "publication_validation" {
				return r, true
			}
		}
		return types.WorkflowTestRecord{}, false
	}

	// 1. Dirty worktree + ValidateProspectiveTree -> BaseHeadSHA == HEAD, HEAD^{tree} != ProspectiveTreeSHA
	//    MUST report UNVERIFIED_PROSPECTIVE_TREE (NEVER "FRESH") and perform zero workspace/store writes!
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// pending edit\nfunc Compute() int { return Value() }\n")
	receipt, err := svc.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
		WorkspacePath: repo,
		Paths:         []string{"app.go"},
	})
	if err != nil {
		t.Fatalf("ValidateProspectiveTree: %v", err)
	}

	wsBefore := snapshotDirTreeForZeroWriteCheck(t, repo)
	sessBefore := snapshotDirTreeForZeroWriteCheck(t, sessDir)

	stUnverified, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(unverified): %v", err)
	}
	rec1, ok := findPubValTest(stUnverified)
	if !ok || rec1.Freshness != "UNVERIFIED_PROSPECTIVE_TREE" {
		t.Fatalf("expected UNVERIFIED_PROSPECTIVE_TREE when worktree differs from HEAD^{tree}, got ok=%v rec=%+v", ok, rec1)
	}
	if !reflect.DeepEqual(wsBefore, snapshotDirTreeForZeroWriteCheck(t, repo)) {
		t.Fatal("F-006: workflow_status mutated workspace")
	}
	if !reflect.DeepEqual(sessBefore, snapshotDirTreeForZeroWriteCheck(t, sessDir)) {
		t.Fatal("F-006: workflow_status mutated sessionsDir")
	}

	// 1b. If dirty edits are reverted so worktree is clean at BaseHeadSHA (HEAD^{tree} != ProspectiveTreeSHA),
	//     must conservatively report STALE (never FRESH)!
	runPhase10Git(t, repo, "checkout", "--", "app.go")
	stReverted, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(reverted): %v", err)
	}
	recRev, ok := findPubValTest(stReverted)
	if !ok || recRev.Freshness != "STALE" {
		t.Fatalf("expected STALE when clean worktree reverted to HEAD^{tree} != ProspectiveTreeSHA, got ok=%v rec=%+v", ok, recRev)
	}
	// Restore pending edit and commit the validated prospective tree.
	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// pending edit\nfunc Compute() int { return Value() }\n")

	// 2. Commit the validated prospective tree -> HEAD^{tree} == receipt.ProspectiveTreeSHA -> MUST report FRESH!
	if _, err := svc.PublishFeatureBranch(ctx, PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		RunChecks:     false,
		Paths:         []string{"app.go"},
		CommitMessage: "feat: commit validated tree",
	}); err != nil {
		t.Fatalf("PublishFeatureBranch: %v", err)
	}
	stFresh, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(fresh): %v", err)
	}
	rec2, ok := findPubValTest(stFresh)
	if !ok || rec2.Freshness != "FRESH" {
		t.Fatalf("expected FRESH when HEAD^{tree} == receipt.ProspectiveTreeSHA, got ok=%v rec=%+v", ok, rec2)
	}

	// 3. HEAD moves to a new commit whose HEAD^{tree} != receipt.ProspectiveTreeSHA -> MUST report STALE!
	writePhase10PubFile(t, repo, "helper.go", "package p10pub\n\nfunc Value() int { return 2 }\n")
	runPhase10Git(t, repo, "add", "helper.go")
	runPhase10Git(t, repo, "commit", "-m", "move head past receipt")
	stMoved, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(moved): %v", err)
	}
	rec3, ok := findPubValTest(stMoved)
	if !ok || rec3.Freshness != "STALE" {
		t.Fatalf("expected STALE after HEAD moved to different tree, got ok=%v rec=%+v", ok, rec3)
	}

	// 4. Expired receipt even when HEAD^{tree} == ProspectiveTreeSHA -> MUST report STALE!
	curHead := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))
	curTree := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD^{tree}"))
	expiredAt := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := svc.PublicationStore().SaveValidationReceipt(&types.PublicationValidationReceipt{
		ReceiptID:          receipt.ReceiptID,
		WorkspaceHash:      wsHash,
		WorkspacePath:      canonWS,
		BaseHeadSHA:        curHead,
		ProspectiveTreeSHA: curTree,
		ValidationCommands: []string{"go_test"},
		ExitCodes:          map[string]int{"go_test": 0},
		Confined:           true,
		ConfinementMode:    types.PublicationConfinementSandboxWrapper,
		ValidatedAt:        expiredAt,
		ExpiresAt:          expiredAt.Add(30 * time.Minute),
	}); err != nil {
		t.Fatalf("save expired receipt: %v", err)
	}
	stExpired, err := svc.GetWorkspaceWorkflowStatus(ctx, repo)
	if err != nil {
		t.Fatalf("GetWorkspaceWorkflowStatus(expired): %v", err)
	}
	rec4, ok := findPubValTest(stExpired)
	if !ok || rec4.Freshness != "STALE" {
		t.Fatalf("expected STALE for expired receipt even when HEAD^{tree} matches, got ok=%v rec=%+v", ok, rec4)
	}
}

func TestPhase10PublishDisablesSubmodulePushRecursion_Batch3_F008(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	// 1. Set up a submodule bare remote with an initial commit on refs/heads/main.
	subRemote := t.TempDir()
	runPhase10Git(t, subRemote, "init", "--bare")
	runPhase10Git(t, subRemote, "symbolic-ref", "HEAD", "refs/heads/main")

	subSeed := t.TempDir()
	runPhase10Git(t, subSeed, "init", "-b", "main")
	runPhase10Git(t, subSeed, "config", "user.name", "CrossVerify Test")
	runPhase10Git(t, subSeed, "config", "user.email", "test@crossverify.local")
	runPhase10Git(t, subSeed, "config", "commit.gpgsign", "false")
	writePhase10PubFile(t, subSeed, "sub.txt", "sub v1\n")
	runPhase10Git(t, subSeed, "add", "sub.txt")
	runPhase10Git(t, subSeed, "commit", "-m", "sub v1")
	runPhase10Git(t, subSeed, "remote", "add", "origin", subRemote)
	runPhase10Git(t, subSeed, "push", "origin", "main:refs/heads/main")

	subRemoteHeadBefore := strings.TrimSpace(runPhase10Git(t, subRemote, "rev-parse", "refs/heads/main"))

	// 2. Create superproject feature branch + bare remote, and add the submodule.
	repo := initPhase10GoGitRepo(t, "feat/f008-sub")
	bareOrigin := t.TempDir()
	runPhase10Git(t, bareOrigin, "init", "--bare")
	runPhase10Git(t, repo, "remote", "add", "origin", bareOrigin)

	runPhase10Git(t, repo, "-c", "protocol.file.allow=always", "submodule", "add", subRemote, "deps/sub")
	runPhase10Git(t, repo, "commit", "-m", "add submodule deps/sub")

	// 3. Make an unpushed commit inside the submodule on branch main and advance the
	//    superproject's submodule pointer WITHOUT pushing to subRemote.
	subDir := filepath.Join(repo, "deps", "sub")
	runPhase10Git(t, subDir, "config", "user.name", "CrossVerify Test")
	runPhase10Git(t, subDir, "config", "user.email", "test@crossverify.local")
	runPhase10Git(t, subDir, "config", "commit.gpgsign", "false")
	runPhase10Git(t, subDir, "checkout", "-B", "main")
	runPhase10Git(t, subDir, "branch", "--set-upstream-to=origin/main", "main")
	writePhase10PubFile(t, subDir, "sub.txt", "sub v2 unpushed\n")
	runPhase10Git(t, subDir, "add", "sub.txt")
	runPhase10Git(t, subDir, "commit", "-m", "sub v2 unpushed")
	subLocalHead := strings.TrimSpace(runPhase10Git(t, subDir, "rev-parse", "HEAD"))
	if subLocalHead == subRemoteHeadBefore {
		t.Fatalf("expected local submodule commit to advance beyond %s", subRemoteHeadBefore)
	}

	runPhase10Git(t, repo, "add", "deps/sub")
	runPhase10Git(t, repo, "commit", "-m", "advance submodule pointer locally")

	// 4. Configure push.recurseSubmodules=on-demand in the superproject; PublishFeatureBranch
	//    MUST override it with -c push.recurseSubmodules=no and --recurse-submodules=no.
	runPhase10Git(t, repo, "config", "push.recurseSubmodules", "on-demand")

	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f008 superproject edit\nfunc Compute() int { return Value() }\n")

	svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AutoPushFeatureBranches:   true,
		AllowedRemoteNames:        []string{"origin"},
		AllowedBranchPatterns:     []string{"feat/*"},
	})

	res, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		Push:          true,
		RunChecks:     true,
		Remote:        "origin",
		Paths:         []string{"app.go"},
		CommitMessage: "feat: publish superproject without submodule push recursion",
	})
	if err != nil {
		t.Fatalf("PublishFeatureBranch failed: %v", err)
	}
	if !res.Committed || !res.Pushed || res.Record == nil {
		t.Fatalf("expected Committed=true and Pushed=true, got: %+v", res)
	}

	// (a) Superproject feature branch pushed cleanly to origin.
	bareRefs := runPhase10Git(t, bareOrigin, "show-ref")
	if !strings.Contains(bareRefs, res.Record.CommitSHA+" refs/heads/feat/f008-sub") {
		t.Fatalf("origin missing pushed refs/heads/feat/f008-sub (%s):\n%s", res.Record.CommitSHA, bareRefs)
	}

	// (b) Submodule bare remote did NOT receive the unpushed submodule commit.
	subRemoteHeadAfter := strings.TrimSpace(runPhase10Git(t, subRemote, "rev-parse", "refs/heads/main"))
	if subRemoteHeadAfter != subRemoteHeadBefore {
		t.Fatalf("F-008: push.recurseSubmodules leaked unpushed submodule commit to subRemote! got %s, want %s",
			subRemoteHeadAfter, subRemoteHeadBefore)
	}
	if subRemoteRefs := runPhase10Git(t, subRemote, "show-ref"); strings.Contains(subRemoteRefs, subLocalHead) {
		t.Fatalf("F-008: subRemote unexpectedly contains unpushed submodule commit %s:\n%s", subLocalHead, subRemoteRefs)
	}
}

func TestPhase10PublishBranchSwitchDuringValidationAbortsCleanly_Batch3_F009(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	repo := initPhase10GoGitRepo(t, "feat/f009-orig")
	origHead := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "HEAD"))

	// Create a sibling branch at the EXACT same commit SHA.
	runPhase10Git(t, repo, "branch", "feat/f009-sibling", origHead)

	// Stage an independent file in the live index and edit app.go in the worktree.
	writePhase10PubFile(t, repo, "staged_keep.txt", "keep me staged\n")
	runPhase10Git(t, repo, "add", "staged_keep.txt")
	liveIndexBefore := runPhase10Git(t, repo, "ls-files", "--stage")

	writePhase10PubFile(t, repo, "app.go", "package p10pub\n\n// f009 edit\nfunc Compute() int { return Value() }\n")

	// Build a cross-platform wrapper that simulates a concurrent checkout switch to the sibling branch
	// at the SAME commit SHA while validation is executing.
	wrapperDir := t.TempDir()
	var wrapperCmd []string
	if runtime.GOOS == "windows" {
		scriptPath := filepath.Join(wrapperDir, "switch_wrapper.cmd")
		body := strings.Join([]string{
			"@echo off",
			"setlocal",
			`set "STAGING_DIR=%~1"`,
			`set "STAGING_TMP=%~2"`,
			fmt.Sprintf(`git -C %q symbolic-ref HEAD refs/heads/feat/f009-sibling || exit /b 21`, repo),
			`cd /d "%STAGING_DIR%" || exit /b 15`,
			`set "TMP=%STAGING_TMP%"`,
			`set "TEMP=%STAGING_TMP%"`,
			"shift",
			"shift",
			`set "CMD_ARGS="`,
			":collect",
			`if "%~1"=="" goto runcmd`,
			`set "CMD_ARGS=%CMD_ARGS% %1"`,
			"shift",
			"goto collect",
			":runcmd",
			"%CMD_ARGS%",
			"exit /b %ERRORLEVEL%",
		}, "\r\n") + "\r\n"
		if err := os.WriteFile(scriptPath, []byte(body), 0o755); err != nil {
			t.Fatalf("write windows switch wrapper: %v", err)
		}
		wrapperCmd = []string{scriptPath, "{staging_dir}", "{staging_tmp}"}
	} else {
		scriptPath := filepath.Join(wrapperDir, "switch_wrapper.sh")
		quotedRepo := "'" + strings.ReplaceAll(repo, "'", `'\''`) + "'"
		body := "#!/bin/sh\n" +
			"set -eu\n" +
			"staging_dir=\"$1\"\n" +
			"staging_tmp=\"$2\"\n" +
			"shift 2\n" +
			fmt.Sprintf("git -C %s symbolic-ref HEAD refs/heads/feat/f009-sibling\n", quotedRepo) +
			"cd \"$staging_dir\"\n" +
			"export TMPDIR=\"$staging_tmp\"\n" +
			"exec \"$@\"\n"
		if err := os.WriteFile(scriptPath, []byte(body), 0o755); err != nil {
			t.Fatalf("write unix switch wrapper: %v", err)
		}
		wrapperCmd = []string{scriptPath, "{staging_dir}", "{staging_tmp}"}
	}

	svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	svc.cfg.Autonomy.ExecSandboxWrapper = wrapperCmd

	res, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        true,
		RunChecks:     true,
		Paths:         []string{"app.go"},
		CommitMessage: "feat: must abort on concurrent branch switch",
	})
	if err == nil {
		t.Fatalf("F-009: expected PublishFeatureBranch to abort when HEAD switched during validation, got res=%+v", res)
	}
	if !strings.Contains(err.Error(), "HEAD checkout changed during publication") {
		t.Fatalf("F-009: expected HEAD checkout changed error, got: %v", err)
	}
	if res != nil && res.Committed {
		t.Fatalf("F-009: expected Committed=false when aborted under index lock, got: %+v", res)
	}

	// Both branch refs and live index must remain completely intact, and .git/index.lock cleaned up.
	if got := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "refs/heads/feat/f009-orig")); got != origHead {
		t.Fatalf("F-009: refs/heads/feat/f009-orig moved from %s to %s", origHead, got)
	}
	if got := strings.TrimSpace(runPhase10Git(t, repo, "rev-parse", "refs/heads/feat/f009-sibling")); got != origHead {
		t.Fatalf("F-009: refs/heads/feat/f009-sibling moved from %s to %s", origHead, got)
	}
	if got := strings.TrimSpace(runPhase10Git(t, repo, "symbolic-ref", "HEAD")); got != "refs/heads/feat/f009-sibling" {
		t.Fatalf("F-009: expected HEAD to remain on refs/heads/feat/f009-sibling, got %q", got)
	}
	if liveIndexAfter := runPhase10Git(t, repo, "ls-files", "--stage"); liveIndexAfter != liveIndexBefore {
		t.Fatalf("F-009: live index was modified despite abort!\nbefore:\n%s\nafter:\n%s", liveIndexBefore, liveIndexAfter)
	}
	if _, statErr := os.Stat(filepath.Join(repo, ".git", "index.lock")); !os.IsNotExist(statErr) {
		t.Fatalf("F-009: expected .git/index.lock cleaned up after abort, statErr=%v", statErr)
	}

	// Subcase 2 (Unified F-001): Push-only branch creation (`Commit: false, Push: true, CreateBranch: true`)
	// MUST apply the same locked HEAD identity check before creating the destination ref or updating HEAD.
	t.Run("push_only_create_branch_aborts_on_concurrent_switch", func(t *testing.T) {
		runPhase10Git(t, repo, "checkout", "feat/f009-orig")
		bareOrigin := t.TempDir()
		runPhase10Git(t, bareOrigin, "init", "--bare")
		runPhase10Git(t, repo, "remote", "add", "origin", bareOrigin)
		liveBefore := runPhase10Git(t, repo, "ls-files", "--stage")

		svcPush, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
			Mode:                      config.GitPolicyModeProtected,
			AutoCommitFeatureBranches: false,
			AutoPushFeatureBranches:   true,
			AllowedRemoteNames:        []string{"origin"},
			AllowedBranchPatterns:     []string{"feat/*"},
		})
		svcPush.cfg.Autonomy.ExecSandboxWrapper = wrapperCmd

		resPush, errPush := svcPush.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
			WorkspacePath: repo,
			Branch:        "feat/f009-push-created",
			CreateBranch:  true,
			Commit:        false,
			Push:          true,
			RunChecks:     true,
			Remote:        "origin",
		})
		if errPush == nil || !strings.Contains(errPush.Error(), "HEAD checkout changed during publication") {
			t.Fatalf("F-001: expected push-only CreateBranch to abort on concurrent checkout switch, got res=%+v err=%v", resPush, errPush)
		}
		if resPush != nil && (resPush.Committed || resPush.Pushed) {
			t.Fatalf("F-001: expected no commit/push on abort, got %+v", resPush)
		}
		// Destination ref must NOT be created locally or remotely; HEAD stays on sibling; live index intact.
		if refs := runPhase10Git(t, repo, "show-ref"); strings.Contains(refs, "refs/heads/feat/f009-push-created") {
			t.Fatalf("F-001: destination ref was created despite abort:\n%s", refs)
		}
		if bareRefs := runPhase10Git(t, bareOrigin, "for-each-ref"); strings.TrimSpace(bareRefs) != "" {
			t.Fatalf("F-001: remote ref leaked despite abort:\n%s", bareRefs)
		}
		if got := strings.TrimSpace(runPhase10Git(t, repo, "symbolic-ref", "HEAD")); got != "refs/heads/feat/f009-sibling" {
			t.Fatalf("F-001: expected HEAD on refs/heads/feat/f009-sibling, got %q", got)
		}
		if liveAfter := runPhase10Git(t, repo, "ls-files", "--stage"); liveAfter != liveBefore {
			t.Fatalf("F-001: live index modified on push-only abort")
		}
		if _, statErr := os.Stat(filepath.Join(repo, ".git", "index.lock")); !os.IsNotExist(statErr) {
			t.Fatalf("F-001: expected .git/index.lock cleaned up after push-only abort, statErr=%v", statErr)
		}
	})
}

func TestPhase10PublishPushOnlyPersistErrorReturnsPopulatedResult_F003(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/f003-push-partial")
	bareOrigin := t.TempDir()
	runPhase10Git(t, bareOrigin, "init", "--bare")
	runPhase10Git(t, repo, "remote", "add", "origin", bareOrigin)

	svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                    config.GitPolicyModeProtected,
		AutoPushFeatureBranches: true,
		AllowedRemoteNames:      []string{"origin"},
		AllowedBranchPatterns:   []string{"feat/*"},
	})
	_, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	// First run a dry-run --run-checks push-only to mint a valid confined receipt for HEAD.
	if _, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        false,
		Push:          true,
		RunChecks:     true,
		Remote:        "origin",
		DryRun:        true,
	}); err != nil {
		t.Fatalf("dry-run push-only validation failed: %v", err)
	}
	// Replace the workspace JSONL publication log path with a directory so SavePublicationRecord fails
	// AFTER git push already succeeded.
	pubLogPath, err := svc.effectivePublicationStore().PublicationRecordPath(wsHash)
	if err != nil {
		t.Fatalf("PublicationRecordPath: %v", err)
	}
	if err := os.MkdirAll(pubLogPath, 0o700); err != nil {
		t.Fatalf("create blocking dir at %s: %v", pubLogPath, err)
	}

	res, err := svc.PublishFeatureBranch(context.Background(), PublishFeatureBranchRequest{
		WorkspacePath: repo,
		Commit:        false,
		Push:          true,
		Remote:        "origin",
	})
	if err == nil {
		t.Fatalf("expected persistence error when publication log path is a directory")
	}
	if res == nil || !res.Pushed || res.CommitSHA == "" {
		t.Fatalf("F-003: expected populated result with Pushed=true & CommitSHA alongside persistence error, got res=%+v err=%v", res, err)
	}
}

func TestPhase10PublishHelperVerifyFailsOnMarker(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")

	repo := initPhase10GoGitRepo(t, "feat/helper-marker-fail")
	svc, _ := newPhase10PublishServiceWithHelper(t, repo, config.GitPolicyConfig{
		Mode:                      config.GitPolicyModeProtected,
		AutoCommitFeatureBranches: true,
		AllowedBranchPatterns:     []string{"feat/*"},
	})
	_, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	writePhase10PubFile(t, repo, ".crossverify_fail_verify", "fail\n")

	if _, err := svc.ValidateProspectiveTree(context.Background(), ValidateProspectiveTreeRequest{
		WorkspacePath: repo,
		Paths:         []string{".crossverify_fail_verify"},
	}); err == nil || (!strings.Contains(err.Error(), "exit 7") && !strings.Contains(err.Error(), "exit status 7") && !strings.Contains(err.Error(), ".crossverify_fail_verify")) {
		t.Fatalf("expected failure marker error (exit 7 / .crossverify_fail_verify), got: %v", err)
	}
	if rec, lerr := svc.PublicationStore().LoadValidationReceiptArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) || rec != nil {
		t.Fatalf("failed marker validation must not persist receipt: rec=%+v err=%v", rec, lerr)
	}
}
