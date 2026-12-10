package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestPathJailSymlinkEscapeAndSensitiveDenylist(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "模块"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	outside := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret-outside\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	// Sensitive files inside workspace
	for _, name := range []string{".env", ".env.local", "tls.key", "cert.pem", "db_credentials.json", "id_rsa"} {
		if err := os.WriteFile(filepath.Join(ws, name), []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	// CJK normal file with 300 lines to test 250-line cap
	var b strings.Builder
	for i := 1; i <= 300; i++ {
		b.WriteString("line-content-中文\n")
	}
	cjkRel := filepath.Join("模块", "说明.md")
	if err := os.WriteFile(filepath.Join(ws, cjkRel), []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write cjk: %v", err)
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	// 1. Traversal blocked
	if _, _, err := sb.ReadFile("../outside.txt", 1, 10); err == nil {
		t.Fatalf("expected traversal error for ../outside.txt")
	}

	// 2. Symlink escape blocked (skip symlink creation if Windows lacks privilege)
	linkPath := filepath.Join(ws, "escape.txt")
	if err := os.Symlink(outside, linkPath); err == nil {
		if _, _, err := sb.ReadFile("escape.txt", 1, 10); err == nil {
			t.Fatalf("expected symlink escape error for escape.txt")
		}
	}

	// 3. Sensitive denylist blocked
	for _, name := range []string{".env", ".env.local", "tls.key", "cert.pem", "db_credentials.json", "id_rsa"} {
		if _, _, err := sb.ReadFile(name, 1, 10); err == nil {
			t.Fatalf("expected sensitive file %s to be denied", name)
		}
	}

	// 4. CJK file reads with line numbers and caps at 250 lines
	content, truncated, err := sb.ReadFile("模块/说明.md", 1, 300)
	if err != nil {
		t.Fatalf("ReadFile CJK failed: %v", err)
	}
	if !truncated {
		t.Fatalf("expected truncated=true when reading 300 lines")
	}
	if !strings.Contains(content, "1: line-content-中文") || !strings.Contains(content, "250: line-content-中文") {
		t.Fatalf("expected 1..250 numbered lines, got head=%q", content[:min(len(content), 200)])
	}
	if strings.Contains(content, "251: ") {
		t.Fatalf("line 251 should have been capped")
	}
}

func TestListGlobGrepRespectNoiseExclusions(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	for _, p := range []string{
		".git/config",
		"node_modules/pkg/index.js",
		"vendor/lib/a.go",
		"src/app.go",
		"src/sub/helper.go",
		".env",
	} {
		full := filepath.Join(ws, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte("package main\n// NEEDLE_TOKEN here\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	entries, err := sb.ListDir("", 3)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	joined := strings.Join(entries, "\n")
	for _, noise := range []string{".git", "node_modules", "vendor"} {
		if strings.Contains(joined, noise) {
			t.Fatalf("ListDir should exclude %s, got:\n%s", noise, joined)
		}
	}
	if !strings.Contains(joined, "src/app.go") {
		t.Fatalf("ListDir missing src/app.go, got:\n%s", joined)
	}

	globbed, err := sb.GlobFiles("**/*.go")
	if err != nil {
		t.Fatalf("GlobFiles: %v", err)
	}
	if len(globbed) != 2 {
		t.Fatalf("expected 2 non-vendor .go files, got %v", globbed)
	}

	matches, _, err := sb.GrepSearch("NEEDLE_TOKEN", "", "*.go", 10)
	if err != nil {
		t.Fatalf("GrepSearch: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("expected 2 grep matches (excluding vendor/.env), got %+v", matches)
	}
}

func TestGitToolsInRepoAndNonGitAndUnbornHead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Non-git directory returns Available=false without error
	nonGit := t.TempDir()
	sb1, err := New(nonGit, nil, nil)
	if err != nil {
		t.Fatalf("New nonGit: %v", err)
	}
	st, err := sb1.GitStatus(ctx)
	if err != nil || st.Available {
		t.Fatalf("non-git GitStatus: want Available=false err=nil, got %+v err=%v", st, err)
	}
	df, err := sb1.GitDiff(ctx, "HEAD", nil)
	if err != nil || df.Available {
		t.Fatalf("non-git GitDiff: want Available=false err=nil, got %+v err=%v", df, err)
	}

	// 2. Fresh git repo with 0 commits (unborn HEAD)
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "test")
	runGit("config", "user.email", "test@example.com")

	sb2, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New repo: %v", err)
	}
	dfUnborn, err := sb2.GitDiff(ctx, "HEAD", nil)
	if err != nil || dfUnborn.Available {
		t.Fatalf("unborn HEAD GitDiff: want Available=false err=nil, got %+v err=%v", dfUnborn, err)
	}

	// 3. Real commit + unstaged edit
	f := filepath.Join(repo, "hello.txt")
	if err := os.WriteFile(f, []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-m", "initial")
	if err := os.WriteFile(f, []byte("v1\nv2\n"), 0o600); err != nil {
		t.Fatalf("modify: %v", err)
	}

	st2, err := sb2.GitStatus(ctx)
	if err != nil || !st2.Available || !strings.Contains(st2.Output, "hello.txt") {
		t.Fatalf("GitStatus failed: %+v err=%v", st2, err)
	}
	df2, err := sb2.GitDiff(ctx, "uncommitted", nil)
	if err != nil || !df2.Available || !strings.Contains(df2.Output, "+v2") {
		t.Fatalf("GitDiff uncommitted failed: %+v err=%v", df2, err)
	}
	lg, err := sb2.GitLog(ctx, 5, "")
	if err != nil || !lg.Available || !strings.Contains(lg.Output, "initial") {
		t.Fatalf("GitLog failed: %+v err=%v", lg, err)
	}
	sh, err := sb2.GitShow(ctx, "HEAD", "hello.txt")
	if err != nil || !sh.Available || !strings.Contains(sh.Output, "v1") {
		t.Fatalf("GitShow failed: %+v err=%v", sh, err)
	}
}

func TestHelperSleep(t *testing.T) {
	if os.Getenv("CROSSVERIFY_SANDBOX_HELPER_SLEEP") != "1" {
		return
	}
	time.Sleep(15 * time.Second)
}

func TestRunVerifyCommandAllowlistUnavailableAndTimeoutKill(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("CROSSVERIFY_SANDBOX_HELPER_SLEEP", "1")
	sleepCmd := []string{exe, "-test.run=^TestHelperSleep$"}

	sb, err := New(ws, map[string]types.VerifyCommand{
		"ok":      {Cmd: []string{"go", "version"}, TimeoutSeconds: 15},
		"missing": {Cmd: []string{"definitely_nonexistent_binary_xyz_999"}, TimeoutSeconds: 5},
		"slow":    {Cmd: sleepCmd, TimeoutSeconds: 1},
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Unknown command ID -> unavailable
	res, err := sb.RunVerifyCommand(ctx, "not_registered")
	if err != nil || res.Status != "unavailable" {
		t.Fatalf("unknown cmd: want unavailable err=nil, got %+v err=%v", res, err)
	}

	// 2. Missing binary -> unavailable
	res, err = sb.RunVerifyCommand(ctx, "missing")
	if err != nil || res.Status != "unavailable" {
		t.Fatalf("missing binary: want unavailable err=nil, got %+v err=%v", res, err)
	}

	// 3. Valid command -> executed exit 0
	res, err = sb.RunVerifyCommand(ctx, "ok")
	if err != nil || res.Status != "executed" || res.ExitCode != 0 || !strings.Contains(res.Output, "go version") {
		t.Fatalf("ok cmd failed: %+v err=%v", res, err)
	}

	// 4. Slow command -> timeout within ~6s and cleanly terminated
	start := time.Now()
	res, err = sb.RunVerifyCommand(ctx, "slow")
	elapsed := time.Since(start)
	if err != nil || res.Status != "timeout" {
		t.Fatalf("slow cmd: want timeout err=nil, got %+v err=%v", res, err)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestGrepSearchBlocksSymlinkEscapeAndSecretSymlink(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	outside := filepath.Join(parent, "outside_secret.txt")
	if err := os.WriteFile(outside, []byte("OUTSIDE_NEEDLE_999\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("ENV_NEEDLE_999\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "ok.txt"), []byte("OK_NEEDLE_999\n"), 0o600); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}

	// Create symlinks inside workspace pointing outside and to .env.
	// If OS refuses symlink creation (unprivileged Windows), verify sensitive dir segment blocking directly too.
	symOutOK := os.Symlink(outside, filepath.Join(ws, "link_outside.txt")) == nil
	symEnvOK := os.Symlink(filepath.Join(ws, ".env"), filepath.Join(ws, "innocent.txt")) == nil

	if err := os.MkdirAll(filepath.Join(ws, "secrets"), 0o755); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "secrets", "token.txt"), []byte("DIR_SECRET_NEEDLE_999\n"), 0o600); err != nil {
		t.Fatalf("write secrets/token.txt: %v", err)
	}

	sb, err := New(ws, nil, []string{"custom_private/**"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	matches, _, err := sb.GrepSearch("NEEDLE_999", "", "", 50)
	if err != nil {
		t.Fatalf("GrepSearch: %v", err)
	}
	for _, m := range matches {
		if m.Path == "link_outside.txt" || m.Path == "innocent.txt" || strings.Contains(m.Path, "secrets") || m.Path == ".env" {
			t.Fatalf("GrepSearch leaked forbidden file: %+v (symOut=%v symEnv=%v)", m, symOutOK, symEnvOK)
		}
	}
	if len(matches) != 1 || matches[0].Path != "ok.txt" {
		t.Fatalf("expected only ok.txt match, got %+v", matches)
	}
}

func TestGitSensitiveFileBypassBlockedAndUTF8Safe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "test")
	runGit("config", "user.email", "test@example.com")

	if err := os.MkdirAll(filepath.Join(repo, "config"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "模块"), 0o755); err != nil {
		t.Fatalf("mkdir cjk: %v", err)
	}
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("TOP_SECRET_ROOT=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "config", ".env"), []byte("TOP_SECRET_NESTED=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "模块", "业务.go"), []byte("package m\n// v1\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Modify both .env and CJK file
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("TOP_SECRET_ROOT=2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "模块", "业务.go"), []byte("package m\n// v2\n"), 0o600)

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. git_show(rev="HEAD:.env", path="") must be denied
	if _, err := sb.GitShow(ctx, "HEAD:.env", ""); err == nil {
		t.Fatalf("expected git_show(rev='HEAD:.env') to be denied")
	}
	// 2. git_show(rev="HEAD", path="config\\.env") backslash bypass must be denied
	if _, err := sb.GitShow(ctx, "HEAD", `config\.env`); err == nil {
		t.Fatalf("expected git_show backslash path to .env to be denied")
	}
	// 3. Commit-level git_show(rev="HEAD", path="") must not leak .env contents
	showHead, err := sb.GitShow(ctx, "HEAD", "")
	if err != nil {
		t.Fatalf("GitShow HEAD: %v", err)
	}
	if strings.Contains(showHead.Output, "TOP_SECRET_ROOT") || strings.Contains(showHead.Output, "TOP_SECRET_NESTED") {
		t.Fatalf("commit-level git_show leaked .env secret:\n%s", showHead.Output)
	}
	// 4. git_diff with ONLY sensitive paths must NOT fall back to diffing entire repo
	diffOnlySecret, err := sb.GitDiff(ctx, "uncommitted", []string{".env"})
	if err == nil && strings.Contains(diffOnlySecret.Output, "v2") {
		t.Fatalf("git_diff with only sensitive paths leaked unrelated repo diff:\n%s", diffOnlySecret.Output)
	}
	// 5. git_diff uncommitted must filter out .env AND preserve unescaped CJK path for Rule 1
	_, inspected, err := sb.ExecuteTool(ctx, "git_diff", `{"base":"uncommitted"}`)
	if err != nil {
		t.Fatalf("ExecuteTool git_diff: %v", err)
	}
	foundCJK := false
	for _, p := range inspected {
		if p == "模块/业务.go" {
			foundCJK = true
		}
		if strings.Contains(p, ".env") {
			t.Fatalf("git_diff inspected leaked .env path: %v", inspected)
		}
	}
	if !foundCJK {
		t.Fatalf("expected unescaped CJK path '模块/业务.go' in git_diff inspected paths, got %v", inspected)
	}

	// 6. capText must produce valid UTF-8 even on multi-byte CJK strings
	cjkBig := strings.Repeat("中文测试字符", 1000)
	capped, trunc := capText(cjkBig, 101, "hint")
	if !trunc || !utf8Valid(capped) {
		t.Fatalf("capText corrupted UTF-8 or failed to truncate: trunc=%v valid=%v", trunc, utf8Valid(capped))
	}
}

func TestRunHardenedGitDiscoveryPreservesSymlinkParentTraversal(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repoA := filepath.Join(root, "repoA")
	repoB := filepath.Join(root, "repoB")
	repoBSub := filepath.Join(repoB, "sub")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatalf("mkdir repoA: %v", err)
	}
	if err := os.MkdirAll(repoBSub, 0o755); err != nil {
		t.Fatalf("mkdir repoB/sub: %v", err)
	}
	initRepo := func(dir string) {
		t.Helper()
		cmd := exec.Command("git", "-C", dir, "init", "-b", "main")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init %s: %v\n%s", dir, err, string(out))
		}
	}
	initRepo(repoA)
	initRepo(repoB)

	linkPath := filepath.Join(repoA, "link_to_b_sub")
	t.Cleanup(func() { _ = os.Remove(linkPath) })
	if err := os.Symlink(repoBSub, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			if jerr := linkShadowDir(repoBSub, linkPath); jerr != nil {
				t.Skipf("symlink and junction creation unsupported: symlink=%v junction=%v", err, jerr)
			}
		} else {
			t.Fatalf("os.Symlink: %v", err)
		}
	}

	absBaseDir := linkPath + string(os.PathSeparator) + ".."
	if filepath.Clean(absBaseDir) != repoA {
		t.Fatalf("test setup invariant broken: Clean(%q) = %q, want %q", absBaseDir, filepath.Clean(absBaseDir), repoA)
	}

	// Verify resolveDiscoveryWorkDir preserves uncleaned `<link>/..` for both abs and relative inputs.
	gotAbsWorkDir, err := resolveDiscoveryWorkDir(absBaseDir)
	if err != nil {
		t.Fatalf("resolveDiscoveryWorkDir(abs): %v", err)
	}
	if gotAbsWorkDir != absBaseDir {
		t.Fatalf("F-003: resolveDiscoveryWorkDir(%q) = %q, must preserve uncleaned traversal", absBaseDir, gotAbsWorkDir)
	}

	t.Chdir(root)
	relBaseDir := filepath.Join("repoA", "link_to_b_sub") + string(os.PathSeparator) + ".."
	gotRelWorkDir, err := resolveDiscoveryWorkDir(relBaseDir)
	if err != nil {
		t.Fatalf("resolveDiscoveryWorkDir(rel): %v", err)
	}
	if !strings.HasSuffix(gotRelWorkDir, string(os.PathSeparator)+relBaseDir) || filepath.Clean(gotRelWorkDir) == gotRelWorkDir {
		t.Fatalf("F-003: resolveDiscoveryWorkDir(%q) = %q, must preserve uncleaned relative traversal", relBaseDir, gotRelWorkDir)
	}

	if runtime.GOOS == "windows" {
		wd, werr := os.Getwd()
		if werr != nil {
			t.Fatalf("Getwd: %v", werr)
		}
		vol := filepath.VolumeName(wd)
		rootRel, rerr := resolveDiscoveryWorkDir(`\foo\..\bar`)
		if rerr != nil || rootRel != vol+`\foo\..\bar` {
			t.Fatalf("resolveDiscoveryWorkDir(root-relative) = %q, err=%v, want %q", rootRel, rerr, vol+`\foo\..\bar`)
		}
		sameDriveRel, serr := resolveDiscoveryWorkDir(vol + `foo\..\bar`)
		if serr != nil || !strings.HasSuffix(sameDriveRel, `\foo\..\bar`) || filepath.Clean(sameDriveRel) == sameDriveRel {
			t.Fatalf("resolveDiscoveryWorkDir(same-drive-relative) = %q, err=%v", sameDriveRel, serr)
		}
		otherVol := "Z:"
		if strings.EqualFold(vol, "Z:") {
			otherVol = "Y:"
		}
		otherDriveRel, oerr := resolveDiscoveryWorkDir(otherVol + `foo\..\bar`)
		if oerr != nil || otherDriveRel != otherVol+`foo\..\bar` {
			t.Fatalf("resolveDiscoveryWorkDir(other-drive-relative) = %q, err=%v, want %q", otherDriveRel, oerr, otherVol+`foo\..\bar`)
		}
	}

	wantRepoB, err := filepath.EvalSymlinks(repoB)
	if err != nil {
		t.Fatalf("EvalSymlinks(repoB): %v", err)
	}

	for _, tc := range []struct {
		name    string
		baseDir string
	}{
		{name: "abs", baseDir: absBaseDir},
		{name: "rel", baseDir: relBaseDir},
	} {
		nativeCmd := exec.Command("git", "rev-parse", "--show-toplevel")
		nativeCmd.Dir = tc.baseDir
		nativeOut, nativeErr := nativeCmd.CombinedOutput()
		if nativeErr != nil {
			t.Fatalf("%s: native git cmd.Dir=%q failed: %v\n%s", tc.name, tc.baseDir, nativeErr, string(nativeOut))
		}
		nativeEval, err := filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(strings.TrimSpace(string(nativeOut)))))
		if err != nil {
			t.Fatalf("%s: EvalSymlinks(nativeOut): %v", tc.name, err)
		}

		out, errOut, code, err := RunHardenedGitWithOptions(ctx, tc.baseDir, GitRunOptions{}, nil, "rev-parse", "--show-toplevel")
		if err != nil || code != 0 {
			t.Fatalf("%s: RunHardenedGitWithOptions failed: code=%d err=%v stderr=%s", tc.name, code, err, errOut)
		}
		gotEval, err := filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(strings.TrimSpace(out))))
		if err != nil {
			t.Fatalf("%s: EvalSymlinks(out): %v", tc.name, err)
		}

		if runtime.GOOS != "windows" {
			if nativeEval != wantRepoB {
				t.Fatalf("%s: unexpected OS chdir result %q, want %q", tc.name, nativeEval, wantRepoB)
			}
			if gotEval != wantRepoB {
				t.Fatalf("%s: F-003 discovery resolved to %q, want %q (repoA=%q)", tc.name, gotEval, wantRepoB, repoA)
			}
		} else {
			// On Windows, Win32 SetCurrentDirectory lexically collapses `<junction>\..` before resolving
			// the reparse point; assert strict parity with native OS/Git cmd.Dir traversal.
			if !strings.EqualFold(gotEval, nativeEval) {
				t.Fatalf("%s: F-003 discovery %q diverged from native git cmd.Dir %q", tc.name, gotEval, nativeEval)
			}
		}
	}

	if runtime.GOOS != "windows" {
		nonexistentParent := filepath.Join(repoA, "does_not_exist") + string(os.PathSeparator) + ".."
		if _, _, code, err := RunHardenedGitWithOptions(ctx, nonexistentParent, GitRunOptions{}, nil, "rev-parse", "--show-toplevel"); err == nil && code == 0 {
			t.Fatalf("F-003: nonexistent parent traversal %q must fail instead of lexically cleaning to repoA", nonexistentParent)
		}
	}
}

func TestSnapshotConfigBaselineEnvPolicy(t *testing.T) {
	unsetEnv := func(key string) {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	hasExact := func(env []string, entry string) bool {
		for _, kv := range env {
			if kv == entry {
				return true
			}
		}
		return false
	}
	hasPrefixCI := func(env []string, prefix string) bool {
		upPrefix := strings.ToUpper(prefix)
		for _, kv := range env {
			if strings.HasPrefix(strings.ToUpper(kv), upPrefix) {
				return true
			}
		}
		return false
	}

	t.Run("strips_arbitrary_overrides_and_sets_pager_and_git_dir", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(tmp, "custom-global.cfg"))
		t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(tmp, "custom-system.cfg"))
		t.Setenv("GIT_CONFIG_PARAMETERS", "'core.autocrlf=false'")
		t.Setenv("GIT_CONFIG_COUNT", "1")
		t.Setenv("GIT_CONFIG_KEY_0", "core.autocrlf")
		t.Setenv("GIT_CONFIG_VALUE_0", "false")
		t.Setenv("GIT_PAGER", "less")
		t.Setenv("GIT_DIR", filepath.Join(tmp, "evil-gitdir"))
		unsetEnv("GIT_CONFIG_NOSYSTEM")

		// sanitizedGitBaseEnv must also strip GIT_CONFIG_KEY_* / GIT_CONFIG_VALUE_*.
		base := sanitizedGitBaseEnv()
		for _, blocked := range []string{"GIT_CONFIG_KEY_0=", "GIT_CONFIG_VALUE_0="} {
			if hasPrefixCI(base, blocked) {
				t.Fatalf("sanitizedGitBaseEnv must strip %s, got %v", blocked, base)
			}
		}

		env := SnapshotConfigBaselineEnv("/repo/.git")
		for _, forbidden := range []string{
			"GIT_CONFIG_GLOBAL=",
			"GIT_CONFIG_SYSTEM=",
			"GIT_CONFIG_NOSYSTEM=",
			"GIT_CONFIG_PARAMETERS=",
			"GIT_CONFIG_COUNT=",
			"GIT_CONFIG_KEY_0=",
			"GIT_CONFIG_VALUE_0=",
		} {
			if hasPrefixCI(env, forbidden) {
				t.Fatalf("SnapshotConfigBaselineEnv must not include %s, got %v", forbidden, env)
			}
		}
		if !hasExact(env, "GIT_PAGER=cat") || hasExact(env, "GIT_PAGER=less") {
			t.Fatalf("SnapshotConfigBaselineEnv must enforce GIT_PAGER=cat, got %v", env)
		}
		if !hasExact(env, "GIT_DIR=/repo/.git") || hasExact(env, "GIT_DIR="+filepath.Join(tmp, "evil-gitdir")) {
			t.Fatalf("SnapshotConfigBaselineEnv must include explicit GIT_DIR=/repo/.git only, got %v", env)
		}

		noDirEnv := SnapshotConfigBaselineEnv("")
		if hasPrefixCI(noDirEnv, "GIT_DIR=") {
			t.Fatalf("SnapshotConfigBaselineEnv(\"\") must omit GIT_DIR, got %v", noDirEnv)
		}
	})

	t.Run("preserves_safe_ambient_suppression", func(t *testing.T) {
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
		t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)

		env := SnapshotConfigBaselineEnv("")
		if !hasExact(env, "GIT_CONFIG_NOSYSTEM=1") {
			t.Fatalf("expected GIT_CONFIG_NOSYSTEM=1 to be preserved, got %v", env)
		}
		if !hasExact(env, "GIT_CONFIG_SYSTEM="+os.DevNull) {
			t.Fatalf("expected GIT_CONFIG_SYSTEM=%s to be preserved, got %v", os.DevNull, env)
		}
		if !hasExact(env, "GIT_CONFIG_GLOBAL="+os.DevNull) {
			t.Fatalf("expected GIT_CONFIG_GLOBAL=%s to be preserved, got %v", os.DevNull, env)
		}
		if !hasExact(env, "GIT_PAGER=cat") {
			t.Fatalf("expected GIT_PAGER=cat, got %v", env)
		}
		if hasPrefixCI(env, "GIT_DIR=") {
			t.Fatalf("expected GIT_DIR to be omitted when empty, got %v", env)
		}
	})

	t.Run("normalizes_devnull_aliases", func(t *testing.T) {
		unsetEnv("GIT_CONFIG_NOSYSTEM")
		t.Setenv("GIT_CONFIG_SYSTEM", " /dev/null ")
		t.Setenv("GIT_CONFIG_GLOBAL", " /dev/null ")

		env := SnapshotConfigBaselineEnv("")
		if !hasExact(env, "GIT_CONFIG_SYSTEM="+os.DevNull) {
			t.Fatalf("expected /dev/null alias to normalize to %s, got %v", os.DevNull, env)
		}
		if !hasExact(env, "GIT_CONFIG_GLOBAL="+os.DevNull) {
			t.Fatalf("expected /dev/null alias to normalize to %s, got %v", os.DevNull, env)
		}

		if runtime.GOOS == "windows" {
			t.Setenv("GIT_CONFIG_SYSTEM", " nul ")
			t.Setenv("GIT_CONFIG_GLOBAL", " NUL ")
			winEnv := SnapshotConfigBaselineEnv("")
			if !hasExact(winEnv, "GIT_CONFIG_SYSTEM="+os.DevNull) {
				t.Fatalf("expected NUL alias on Windows to normalize to %s, got %v", os.DevNull, winEnv)
			}
			if !hasExact(winEnv, "GIT_CONFIG_GLOBAL="+os.DevNull) {
				t.Fatalf("expected NUL alias on Windows to normalize to %s, got %v", os.DevNull, winEnv)
			}
		}
	})

	t.Run("preserves_explicitly_empty_config_paths_and_strips_whitespace", func(t *testing.T) {
		unsetEnv("GIT_CONFIG_NOSYSTEM")
		t.Setenv("GIT_CONFIG_GLOBAL", "   ")
		t.Setenv("GIT_CONFIG_SYSTEM", "   ")
		wsEnv := SnapshotConfigBaselineEnv("")
		if hasPrefixCI(wsEnv, "GIT_CONFIG_GLOBAL=") || hasPrefixCI(wsEnv, "GIT_CONFIG_SYSTEM=") {
			t.Fatalf("expected whitespace-only GIT_CONFIG_GLOBAL/SYSTEM to be stripped, got %v", wsEnv)
		}

		// On POSIX, os.Setenv(key, "") sets an explicitly present empty env var (Git suppresses global/system config).
		if runtime.GOOS != "windows" {
			t.Setenv("GIT_CONFIG_GLOBAL", "")
			t.Setenv("GIT_CONFIG_SYSTEM", "")
			emptyEnv := SnapshotConfigBaselineEnv("")
			if !hasExact(emptyEnv, "GIT_CONFIG_GLOBAL=") {
				t.Fatalf("expected explicitly empty GIT_CONFIG_GLOBAL= to be preserved, got %v", emptyEnv)
			}
			if !hasExact(emptyEnv, "GIT_CONFIG_SYSTEM=") {
				t.Fatalf("expected explicitly empty GIT_CONFIG_SYSTEM= to be preserved, got %v", emptyEnv)
			}
		}
	})
}

func TestPrepareIsolatedGitEnvHonorsSuppressionAndStripsOverrides(t *testing.T) {
	unsetEnv := func(key string) {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	unsetEnv("GIT_CONFIG")
	unsetEnv("GIT_CONFIG_GLOBAL")
	unsetEnv("GIT_CONFIG_SYSTEM")
	unsetEnv("GIT_CONFIG_NOSYSTEM")
	unsetEnv("GIT_CONFIG_PARAMETERS")
	unsetEnv("GIT_CONFIG_COUNT")
	unsetEnv("GIT_CONFIG_KEY_0")
	unsetEnv("GIT_CONFIG_VALUE_0")

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if out, err := exec.Command("git", "-C", repo, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}

	fakeHome := filepath.Join(tmp, "home")
	if err := os.MkdirAll(fakeHome, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, ".gitconfig"), []byte("[core]\n\teol = lf\n"), 0o600); err != nil {
		t.Fatalf("write .gitconfig: %v", err)
	}
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))

	evilCfg := filepath.Join(tmp, "evil.cfg")
	if err := os.WriteFile(evilCfg, []byte("[core]\n\tsafecrlf = warn\n"), 0o600); err != nil {
		t.Fatalf("write evil.cfg: %v", err)
	}

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	readShadowConfig := func() string {
		t.Helper()
		env, cleanup, errOut, code, err := sb.prepareIsolatedGitEnv(context.Background(), GitRunOptions{})
		if err != nil || code != 0 {
			t.Fatalf("prepareIsolatedGitEnv failed: code=%d err=%v stderr=%s", code, err, errOut)
		}
		defer cleanup()
		for _, kv := range env {
			if strings.HasPrefix(kv, "GIT_DIR=") {
				data, rerr := os.ReadFile(filepath.Join(strings.TrimPrefix(kv, "GIT_DIR="), "config"))
				if rerr != nil {
					t.Fatalf("read shadow/config: %v", rerr)
				}
				return string(data)
			}
		}
		t.Fatalf("GIT_DIR missing from prepareIsolatedGitEnv output")
		return ""
	}

	// 1. Default global config is read, while GIT_CONFIG_KEY_*/VALUE_*/COUNT/PARAMETERS are stripped.
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.longpaths")
	t.Setenv("GIT_CONFIG_VALUE_0", "true")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'core.safecrlf=warn'")
	cfgDefault := readShadowConfig()
	if !strings.Contains(cfgDefault, "eol = \"lf\"") {
		t.Fatalf("expected global .gitconfig eol=\"lf\" in shadow/config, got:\n%s", cfgDefault)
	}
	if strings.Contains(cfgDefault, "longpaths") || strings.Contains(cfgDefault, "safecrlf") {
		t.Fatalf("expected GIT_CONFIG_KEY_*/PARAMETERS overrides stripped from shadow/config, got:\n%s", cfgDefault)
	}
	unsetEnv("GIT_CONFIG_COUNT")
	unsetEnv("GIT_CONFIG_KEY_0")
	unsetEnv("GIT_CONFIG_VALUE_0")
	unsetEnv("GIT_CONFIG_PARAMETERS")

	// 2. Non-devnull GIT_CONFIG_GLOBAL is stripped.
	t.Setenv("GIT_CONFIG_GLOBAL", evilCfg)
	cfgNonDevNull := readShadowConfig()
	if strings.Contains(cfgNonDevNull, "safecrlf") {
		t.Fatalf("expected non-devnull GIT_CONFIG_GLOBAL to be stripped from shadow/config, got:\n%s", cfgNonDevNull)
	}

	// 3. Ambient GIT_CONFIG_GLOBAL=os.DevNull (and explicitly empty GIT_CONFIG_GLOBAL="" on POSIX) are honored.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	cfgGlobalSuppressed := readShadowConfig()
	if strings.Contains(cfgGlobalSuppressed, "eol =") {
		t.Fatalf("expected ambient GIT_CONFIG_GLOBAL=%s to suppress global config in shadow/config, got:\n%s", os.DevNull, cfgGlobalSuppressed)
	}
	if runtime.GOOS != "windows" {
		t.Setenv("GIT_CONFIG_GLOBAL", "")
		cfgGlobalEmpty := readShadowConfig()
		if strings.Contains(cfgGlobalEmpty, "eol =") {
			t.Fatalf("expected explicitly empty GIT_CONFIG_GLOBAL=\"\" to suppress global config in shadow/config, got:\n%s", cfgGlobalEmpty)
		}
	}
	unsetEnv("GIT_CONFIG_GLOBAL")

	// 4. Ambient GIT_CONFIG_NOSYSTEM=1 and GIT_CONFIG_SYSTEM=os.DevNull are honored when system config has allowlisted keys.
	localCfgRaw, _ := os.ReadFile(filepath.Join(repo, ".git", "config"))
	localCfgLow := strings.ToLower(string(localCfgRaw))
	sysCmd := exec.Command("git", "config", "--system", "--list", "-z")
	sysOut, sysErr := sysCmd.Output()
	if sysErr == nil {
		var sysAllowKey string
		for _, rec := range strings.Split(string(sysOut), "\x00") {
			if rec == "" {
				continue
			}
			k := strings.ToLower(strings.SplitN(rec, "\n", 2)[0])
			if k == "core.repositoryformatversion" || !allowedShadowGitConfigKeys[k] {
				continue
			}
			dot := strings.IndexByte(k, '.')
			subKey := k[dot+1:]
			if !strings.Contains(localCfgLow, subKey) {
				sysAllowKey = subKey
				break
			}
		}
		if sysAllowKey != "" {
			cfgWithSys := readShadowConfig()
			if !strings.Contains(strings.ToLower(cfgWithSys), sysAllowKey) {
				t.Fatalf("expected system config key %q in baseline shadow/config, got:\n%s", sysAllowKey, cfgWithSys)
			}

			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			cfgNoSys := readShadowConfig()
			if strings.Contains(strings.ToLower(cfgNoSys), sysAllowKey) {
				t.Fatalf("expected GIT_CONFIG_NOSYSTEM=1 to suppress system key %q in shadow/config, got:\n%s", sysAllowKey, cfgNoSys)
			}
			unsetEnv("GIT_CONFIG_NOSYSTEM")

			t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
			cfgDevNullSys := readShadowConfig()
			if strings.Contains(strings.ToLower(cfgDevNullSys), sysAllowKey) {
				t.Fatalf("expected GIT_CONFIG_SYSTEM=%s to suppress system key %q in shadow/config, got:\n%s", os.DevNull, sysAllowKey, cfgDevNullSys)
			}
		}
	}
}

func TestHardenedGitDiscoveryUsesSnapshotConfigBaselineEnv(t *testing.T) {
	unsetEnv := func(key string) {
		t.Setenv(key, "")
		_ = os.Unsetenv(key)
	}
	for _, k := range []string{
		"GIT_CONFIG",
		"GIT_CONFIG_GLOBAL",
		"GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_NOSYSTEM",
		"GIT_CONFIG_PARAMETERS",
		"GIT_CONFIG_COUNT",
		"GIT_CONFIG_KEY_0",
		"GIT_CONFIG_VALUE_0",
		"GIT_DIR",
		"GIT_WORK_TREE",
		"GIT_INDEX_FILE",
	} {
		unsetEnv(k)
	}

	rawTmp := t.TempDir()
	canonTmp, err := filepath.EvalSymlinks(rawTmp)
	if err != nil {
		canonTmp = filepath.Clean(rawTmp)
	}

	gitDir := filepath.Join(canonTmp, "repo.git")
	workTreeDir := filepath.Join(canonTmp, "worktree")
	outerDir := filepath.Join(canonTmp, "outer")
	fakeHome := filepath.Join(canonTmp, "home")
	fakeXDG := filepath.Join(canonTmp, "xdg")
	for _, d := range []string{gitDir, workTreeDir, outerDir, fakeHome, fakeXDG} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	if out, err := exec.Command("git", "--git-dir="+gitDir, "init").CombinedOutput(); err != nil {
		t.Fatalf("git --git-dir init: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "--git-dir="+gitDir, "config", "core.bare", "false").CombinedOutput(); err != nil {
		t.Fatalf("git config core.bare false: %v\n%s", err, string(out))
	}
	if err := os.WriteFile(filepath.Join(workTreeDir, "tracked.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write tracked.txt: %v", err)
	}
	if out, err := exec.Command("git", "--git-dir="+gitDir, "--work-tree="+workTreeDir, "add", "tracked.txt").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "--git-dir="+gitDir, "--work-tree="+workTreeDir, "-c", "user.email=test@example.com", "-c", "user.name=Test", "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, string(out))
	}

	includedCfg := filepath.Join(fakeHome, "included.cfg")
	if err := os.WriteFile(includedCfg, []byte("[core]\n\tworktree = "+filepath.ToSlash(workTreeDir)+"\n\tabbrev = 4\n"), 0o600); err != nil {
		t.Fatalf("write included.cfg: %v", err)
	}

	canonGitDirSlash := strings.TrimRight(filepath.ToSlash(gitDir), "/")
	// Note: for a standalone GIT_DIR (not `<repo>/.git`), Git's `gitdir:` matches `<gitDir>` (whereas `<gitDir>/` expands to `<gitDir>/**`).
	globalCfg := "[includeIf \"gitdir:" + canonGitDirSlash + "\"]\n\tpath = " + filepath.ToSlash(includedCfg) + "\n"
	if err := os.WriteFile(filepath.Join(fakeHome, ".gitconfig"), []byte(globalCfg), 0o600); err != nil {
		t.Fatalf("write .gitconfig: %v", err)
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", fakeXDG)

	normPath := func(p string) string {
		clean := filepath.Clean(filepath.FromSlash(strings.TrimSpace(p)))
		if eval, eerr := filepath.EvalSymlinks(clean); eerr == nil {
			return eval
		}
		return clean
	}
	samePath := func(a, b string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	splitLines := func(s string) []string {
		trimmed := strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
		if trimmed == "" {
			return nil
		}
		return strings.Split(trimmed, "\n")
	}

	runRealGitRevParse := func(rpArgs ...string) (string, int) {
		t.Helper()
		args := append([]string{"--git-dir=" + gitDir, "rev-parse"}, rpArgs...)
		cmd := exec.Command("git", args...)
		cmd.Dir = outerDir
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			return stdout.String(), 0
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return stdout.String(), exitErr.ExitCode()
		}
		t.Fatalf("real git exec failed: %v (stderr=%s)", err, stderr.String())
		return "", -1
	}

	// 1. Prove FIRST what real Git outputs for `--show-toplevel` and `--show-toplevel --short HEAD`
	// with $HOME/.gitconfig includeIf -> included.cfg (`core.worktree` + `core.abbrev = 4`).
	realOut, realCode := runRealGitRevParse("--show-toplevel")
	if realCode != 0 {
		t.Fatalf("real git --git-dir=%q rev-parse --show-toplevel failed (code=%d)", gitDir, realCode)
	}
	realTop := normPath(realOut)
	t.Logf("real git rev-parse --show-toplevel output=%q (workTreeDir=%q, outerDir=%q)", realTop, normPath(workTreeDir), normPath(outerDir))

	realShortOut, realShortCode := runRealGitRevParse("--show-toplevel", "--short", "HEAD")
	if realShortCode != 0 {
		t.Fatalf("real git rev-parse --show-toplevel --short HEAD failed (code=%d)", realShortCode)
	}
	realLines := splitLines(realShortOut)
	if len(realLines) != 2 {
		t.Fatalf("expected 2 lines from real git rev-parse --show-toplevel --short HEAD, got %q", realShortOut)
	}
	if len(realLines[1]) != 4 {
		t.Fatalf("expected real git to honor included.cfg core.abbrev=4 via [includeIf], got %q", realLines[1])
	}

	ctx := context.Background()
	gotOut, gotErr, gotCode, err := RunHardenedGitWithOptions(ctx, outerDir, GitRunOptions{GitDir: gitDir}, nil, "rev-parse", "--show-toplevel")
	if err != nil || gotCode != 0 {
		t.Fatalf("RunHardenedGitWithOptions discovery failed: code=%d err=%v stderr=%s", gotCode, err, gotErr)
	}
	if !samePath(normPath(gotOut), realTop) {
		t.Fatalf("RunHardenedGitWithOptions discovery --show-toplevel = %q, want exact parity with real git %q", normPath(gotOut), realTop)
	}

	gotShortOut, gotShortErr, gotShortCode, err := RunHardenedGitWithOptions(ctx, outerDir, GitRunOptions{GitDir: gitDir}, nil, "rev-parse", "--show-toplevel", "--short", "HEAD")
	if err != nil || gotShortCode != 0 {
		t.Fatalf("RunHardenedGitWithOptions discovery --short failed: code=%d err=%v stderr=%s", gotShortCode, err, gotShortErr)
	}
	gotLines := splitLines(gotShortOut)
	if len(gotLines) != 2 || !samePath(normPath(gotLines[0]), normPath(realLines[0])) || gotLines[1] != realLines[1] {
		t.Fatalf("RunHardenedGitWithOptions discovery = %q, want exact parity with real git %q (must honor $HOME/.gitconfig includeIf)", gotShortOut, realShortOut)
	}

	// 2. Verify ambient GIT_CONFIG_GLOBAL=os.DevNull suppresses $HOME/.gitconfig identically in real Git and hardened discovery.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	supRealOut, supRealCode := runRealGitRevParse("--show-toplevel", "--short", "HEAD")
	supGotOut, supGotErr, supGotCode, err := RunHardenedGitWithOptions(ctx, outerDir, GitRunOptions{GitDir: gitDir}, nil, "rev-parse", "--show-toplevel", "--short", "HEAD")
	if err != nil {
		t.Fatalf("RunHardenedGitWithOptions with GIT_CONFIG_GLOBAL=DevNull errored: %v (stderr=%s)", err, supGotErr)
	}
	if supGotCode != supRealCode {
		t.Fatalf("with GIT_CONFIG_GLOBAL=%s, discovery exit=%d != real git exit=%d (stderr=%s)", os.DevNull, supGotCode, supRealCode, supGotErr)
	}
	supRealLines := splitLines(supRealOut)
	supGotLines := splitLines(supGotOut)
	if len(supRealLines) != 2 || len(supGotLines) != 2 || !samePath(normPath(supGotLines[0]), normPath(supRealLines[0])) || supGotLines[1] != supRealLines[1] {
		t.Fatalf("with GIT_CONFIG_GLOBAL=%s, discovery=%q != real git=%q", os.DevNull, supGotOut, supRealOut)
	}
	if len(supGotLines[1]) <= 4 {
		t.Fatalf("with GIT_CONFIG_GLOBAL=%s, expected core.abbrev=4 from $HOME/.gitconfig to be suppressed, got %q", os.DevNull, supGotLines[1])
	}

	// 3. On POSIX, explicitly empty GIT_CONFIG_GLOBAL="" must also suppress $HOME/.gitconfig identically.
	if runtime.GOOS != "windows" {
		t.Setenv("GIT_CONFIG_GLOBAL", "")
		emptyRealOut, emptyRealCode := runRealGitRevParse("--show-toplevel", "--short", "HEAD")
		emptyGotOut, emptyGotErr, emptyGotCode, err := RunHardenedGitWithOptions(ctx, outerDir, GitRunOptions{GitDir: gitDir}, nil, "rev-parse", "--show-toplevel", "--short", "HEAD")
		if err != nil {
			t.Fatalf("RunHardenedGitWithOptions with GIT_CONFIG_GLOBAL=\"\" errored: %v (stderr=%s)", err, emptyGotErr)
		}
		if emptyGotCode != emptyRealCode {
			t.Fatalf("with GIT_CONFIG_GLOBAL=\"\", discovery exit=%d != real git exit=%d (stderr=%s)", emptyGotCode, emptyRealCode, emptyGotErr)
		}
		emptyRealLines := splitLines(emptyRealOut)
		emptyGotLines := splitLines(emptyGotOut)
		if len(emptyRealLines) != 2 || len(emptyGotLines) != 2 || !samePath(normPath(emptyGotLines[0]), normPath(emptyRealLines[0])) || emptyGotLines[1] != emptyRealLines[1] {
			t.Fatalf("with GIT_CONFIG_GLOBAL=\"\", discovery=%q != real git=%q", emptyGotOut, emptyRealOut)
		}
		if len(emptyGotLines[1]) <= 4 {
			t.Fatalf("with GIT_CONFIG_GLOBAL=\"\", expected core.abbrev=4 from $HOME/.gitconfig to be suppressed, got %q", emptyGotLines[1])
		}
	}
	unsetEnv("GIT_CONFIG_GLOBAL")

	// 4. Verify buildDiscoveryGitEnv strips non-devnull config overrides while preserving GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE and safe suppression.
	evilGlobalCfg := filepath.Join(canonTmp, "evil-global.cfg")
	if err := os.WriteFile(evilGlobalCfg, []byte("[core]\n\tabbrev = 5\n"), 0o600); err != nil {
		t.Fatalf("write evil-global.cfg: %v", err)
	}
	evilSysCfg := filepath.Join(canonTmp, "evil-system.cfg")
	if err := os.WriteFile(evilSysCfg, []byte("[core]\n\tabbrev = 6\n"), 0o600); err != nil {
		t.Fatalf("write evil-system.cfg: %v", err)
	}

	t.Setenv("GIT_CONFIG_GLOBAL", evilGlobalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", evilSysCfg)
	t.Setenv("GIT_CONFIG_PARAMETERS", "'core.abbrev=5'")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.abbrev")
	t.Setenv("GIT_CONFIG_VALUE_0", "5")
	unsetEnv("GIT_CONFIG_NOSYSTEM")

	// Non-devnull GIT_CONFIG_GLOBAL/PARAMETERS/COUNT/KEY_* must be stripped, so discovery still sees $HOME/.gitconfig (abbrev=4), not evil overrides (5).
	strippedOut, strippedErr, strippedCode, err := RunHardenedGitWithOptions(ctx, outerDir, GitRunOptions{GitDir: gitDir}, nil, "rev-parse", "--show-toplevel", "--short", "HEAD")
	if err != nil || strippedCode != 0 {
		t.Fatalf("RunHardenedGitWithOptions with evil config env failed: code=%d err=%v stderr=%s", strippedCode, err, strippedErr)
	}
	strippedLines := splitLines(strippedOut)
	if len(strippedLines) != 2 || len(strippedLines[1]) != 4 {
		t.Fatalf("expected stripped evil config overrides to preserve $HOME/.gitconfig abbrev=4, got %q", strippedOut)
	}

	hasExact := func(env []string, entry string) bool {
		for _, kv := range env {
			if kv == entry {
				return true
			}
		}
		return false
	}
	hasPrefixCI := func(env []string, prefix string) bool {
		upPrefix := strings.ToUpper(prefix)
		for _, kv := range env {
			if strings.HasPrefix(strings.ToUpper(kv), upPrefix) {
				return true
			}
		}
		return false
	}

	opts := GitRunOptions{
		GitDir:    gitDir,
		WorkTree:  workTreeDir,
		IndexFile: filepath.Join(gitDir, "custom.index"),
	}
	discEnv := buildDiscoveryGitEnv(opts)
	for _, forbidden := range []string{
		"GIT_CONFIG_GLOBAL=",
		"GIT_CONFIG_SYSTEM=",
		"GIT_CONFIG_NOSYSTEM=",
		"GIT_CONFIG_PARAMETERS=",
		"GIT_CONFIG_COUNT=",
		"GIT_CONFIG_KEY_0=",
		"GIT_CONFIG_VALUE_0=",
	} {
		if hasPrefixCI(discEnv, forbidden) {
			t.Fatalf("buildDiscoveryGitEnv must strip %s, got %v", forbidden, discEnv)
		}
	}
	for _, expected := range []string{
		"GIT_DIR=" + opts.GitDir,
		"GIT_WORK_TREE=" + opts.WorkTree,
		"GIT_INDEX_FILE=" + opts.IndexFile,
	} {
		if !hasExact(discEnv, expected) {
			t.Fatalf("buildDiscoveryGitEnv must preserve %q, got %v", expected, discEnv)
		}
	}

	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	supEnv := buildDiscoveryGitEnv(opts)
	for _, expected := range []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_SYSTEM=" + os.DevNull,
	} {
		if !hasExact(supEnv, expected) {
			t.Fatalf("buildDiscoveryGitEnv must preserve safe suppression %q, got %v", expected, supEnv)
		}
	}
	if runtime.GOOS != "windows" {
		t.Setenv("GIT_CONFIG_GLOBAL", "")
		t.Setenv("GIT_CONFIG_SYSTEM", "")
		emptyEnv := buildDiscoveryGitEnv(opts)
		for _, expected := range []string{"GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM="} {
			if !hasExact(emptyEnv, expected) {
				t.Fatalf("buildDiscoveryGitEnv must preserve explicit empty %q on POSIX, got %v", expected, emptyEnv)
			}
		}
	}
}

func TestShadowGitIndexIsolationRelativeOverrideAndFailClosedBounds(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	runGitIn := func(dir string, extraEnv []string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), extraEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, err, string(out))
		}
	}
	runGitIn(repo, nil, "init", "-b", "main")
	runGitIn(repo, nil, "config", "user.email", "test@crossverify.local")
	runGitIn(repo, nil, "config", "user.name", "CrossVerify Test")
	runGitIn(repo, nil, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(repo, "base.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatalf("write base.txt: %v", err)
	}
	runGitIn(repo, nil, "add", "base.txt")
	runGitIn(repo, nil, "commit", "-m", "init")

	// Create a distinct alternate relative index inside repo (.git/alt.index) staging only alt.txt.
	if err := os.WriteFile(filepath.Join(repo, "alt.txt"), []byte("staged in alt\n"), 0o644); err != nil {
		t.Fatalf("write alt.txt: %v", err)
	}
	altIdxAbs := filepath.Join(repo, ".git", "alt.index")
	runGitIn(repo, []string{"GIT_INDEX_FILE=" + altIdxAbs}, "read-tree", "HEAD")
	runGitIn(repo, []string{"GIT_INDEX_FILE=" + altIdxAbs}, "add", "alt.txt")

	// 1. Direct relative opts.IndexFile MUST resolve against Git's effective -C repo dir,
	//    NOT the Go process's unrelated working directory (F-002), and always point GIT_INDEX_FILE
	//    at the temporary shadow copy (never live .git/alt.index).
	unrelatedCWD := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(unrelatedCWD); err != nil {
		t.Fatalf("Chdir(%s): %v", unrelatedCWD, err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	env, cleanup, _, nonGitCode, prepErr := sb.prepareIsolatedGitEnv(ctx, GitRunOptions{
		IndexFile: filepath.Join(".git", "alt.index"),
	})
	if prepErr != nil || nonGitCode != 0 {
		t.Fatalf("prepareIsolatedGitEnv relative override failed: code=%d err=%v", nonGitCode, prepErr)
	}
	defer cleanup()
	var gotIdx string
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_INDEX_FILE=") {
			gotIdx = strings.TrimPrefix(kv, "GIT_INDEX_FILE=")
		}
	}
	if gotIdx == "" || filepath.Clean(gotIdx) == filepath.Clean(altIdxAbs) {
		t.Fatalf("expected GIT_INDEX_FILE to point to shadow copy, got %q (live=%q)", gotIdx, altIdxAbs)
	}

	out, errOut, code, runErr := RunHardenedGitWithOptions(ctx, repo, GitRunOptions{
		IndexFile: filepath.Join(".git", "alt.index"),
	}, nil, "diff", "--cached", "--name-only")
	if runErr != nil || code != 0 {
		t.Fatalf("RunHardenedGitWithOptions relative IndexFile failed: code=%d err=%v stderr=%s", code, runErr, errOut)
	}
	if strings.TrimSpace(out) != "alt.txt" {
		t.Fatalf("expected alt.txt from relative GIT_INDEX_FILE override, got %q", out)
	}

	// 2. Oversized index MUST fail closed instead of falling back to live index (F-001).
	prevMax := shadowIndexMaxBytes
	shadowIndexMaxBytes = 16
	t.Cleanup(func() { shadowIndexMaxBytes = prevMax })
	if _, _, _, _, err := sb.prepareIsolatedGitEnv(ctx, GitRunOptions{}); err == nil || !strings.Contains(err.Error(), "exceeds shadow copy limit") {
		t.Fatalf("expected fail-closed oversized shadow index error, got: %v", err)
	}

	// 3. Non-regular index path (directory) MUST fail closed (F-001).
	dirIdx := filepath.Join(repo, ".git", "dir_not_index")
	if err := os.MkdirAll(dirIdx, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dirIdx, err)
	}
	shadowIndexMaxBytes = prevMax
	if _, _, _, _, err := sb.prepareIsolatedGitEnv(ctx, GitRunOptions{IndexFile: dirIdx}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected fail-closed non-regular index error, got: %v", err)
	}
}

func TestShadowGitSplitIndexIsolationAndUntouchedLiveFiles(t *testing.T) {
	ctx := context.Background()
	for _, indexVer := range []string{"2", "4"} {
		t.Run("index_v"+indexVer, func(t *testing.T) {
			repo := t.TempDir()
			runGitIn := func(args ...string) {
				t.Helper()
				cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
				}
			}
			runGitIn("init", "-b", "main")
			runGitIn("config", "user.email", "test@crossverify.local")
			runGitIn("config", "user.name", "CrossVerify Test")
			runGitIn("config", "commit.gpgsign", "false")
			runGitIn("config", "core.splitIndex", "true")
			runGitIn("config", "splitIndex.maxPercentChange", "100")

			if err := os.WriteFile(filepath.Join(repo, "base.txt"), []byte("v1\n"), 0o644); err != nil {
				t.Fatalf("write base.txt: %v", err)
			}
			if err := os.WriteFile(filepath.Join(repo, "keep.txt"), []byte("keep\n"), 0o644); err != nil {
				t.Fatalf("write keep.txt: %v", err)
			}
			runGitIn("update-index", "--index-version", indexVer)
			runGitIn("add", "base.txt", "keep.txt")
			runGitIn("commit", "-m", "init")

			// Force a real split index with a sharedindex.<oid> base and staged delta edits.
			runGitIn("update-index", "--split-index", "--index-version", indexVer)
			if err := os.WriteFile(filepath.Join(repo, "base.txt"), []byte("v2 modified\n"), 0o644); err != nil {
				t.Fatalf("modify base.txt: %v", err)
			}
			if err := os.WriteFile(filepath.Join(repo, "staged.txt"), []byte("new staged file\n"), 0o644); err != nil {
				t.Fatalf("write staged.txt: %v", err)
			}
			runGitIn("add", "base.txt", "staged.txt")

			gitDir := filepath.Join(repo, ".git")
			sharedMatches, err := filepath.Glob(filepath.Join(gitDir, "sharedindex.*"))
			if err != nil || len(sharedMatches) == 0 {
				t.Fatalf("expected live .git/sharedindex.* file in split-index repo, matches=%v err=%v", sharedMatches, err)
			}
			liveIdx := filepath.Join(gitDir, "index")
			liveShared := sharedMatches[0]

			type fileSnap struct {
				data  []byte
				mtime time.Time
			}
			snap := func(p string) fileSnap {
				t.Helper()
				info, serr := os.Stat(p)
				if serr != nil {
					t.Fatalf("stat %s: %v", p, serr)
				}
				b, rerr := os.ReadFile(p)
				if rerr != nil {
					t.Fatalf("read %s: %v", p, rerr)
				}
				return fileSnap{data: b, mtime: info.ModTime()}
			}
			idxBefore := snap(liveIdx)
			sharedBefore := snap(liveShared)

			out, errOut, code, runErr := RunHardenedGit(ctx, repo, "diff", "--cached", "--name-only")
			if runErr != nil || code != 0 {
				t.Fatalf("RunHardenedGit diff --cached failed in split-index v%s repo: code=%d err=%v stderr=%s", indexVer, code, runErr, errOut)
			}
			gotLines := strings.Fields(strings.TrimSpace(out))
			if len(gotLines) != 2 || gotLines[0] != "base.txt" || gotLines[1] != "staged.txt" {
				t.Fatalf("expected staged [base.txt staged.txt] from split-index v%s repo, got %q", indexVer, out)
			}

			// Verify status also reads split-index cleanly (including untouched keep.txt from shared base).
			lsOut, lsErr, lsCode, lsRunErr := RunHardenedGit(ctx, repo, "ls-files")
			if lsRunErr != nil || lsCode != 0 {
				t.Fatalf("RunHardenedGit ls-files failed in split-index v%s repo: code=%d err=%v stderr=%s", indexVer, lsCode, lsRunErr, lsErr)
			}
			lsFiles := strings.Fields(strings.TrimSpace(lsOut))
			if len(lsFiles) != 3 || lsFiles[0] != "base.txt" || lsFiles[1] != "keep.txt" || lsFiles[2] != "staged.txt" {
				t.Fatalf("expected [base.txt keep.txt staged.txt] from ls-files in split-index v%s repo, got %q", indexVer, lsOut)
			}

			// Verify both live index files remained completely untouched.
			idxAfter := snap(liveIdx)
			sharedAfter := snap(liveShared)
			if !bytes.Equal(idxBefore.data, idxAfter.data) || !idxBefore.mtime.Equal(idxAfter.mtime) {
				t.Fatalf("live .git/index mutated during hardened read (mtime before=%v after=%v)", idxBefore.mtime, idxAfter.mtime)
			}
			if !bytes.Equal(sharedBefore.data, sharedAfter.data) || !sharedBefore.mtime.Equal(sharedAfter.mtime) {
				t.Fatalf("live %s mutated during hardened read (mtime before=%v after=%v)", filepath.Base(liveShared), sharedBefore.mtime, sharedAfter.mtime)
			}

			// Verify oversized sharedindex.<oid> fails closed.
			if len(sharedBefore.data) > len(idxBefore.data) {
				sb, sberr := New(repo, nil, nil)
				if sberr != nil {
					t.Fatalf("sandbox.New: %v", sberr)
				}
				prevMax := shadowIndexMaxBytes
				shadowIndexMaxBytes = int64(len(idxBefore.data))
				t.Cleanup(func() { shadowIndexMaxBytes = prevMax })
				if _, _, _, _, serr := sb.prepareIsolatedGitEnv(ctx, GitRunOptions{}); serr == nil || !strings.Contains(serr.Error(), "exceeds shadow copy limit") {
					t.Fatalf("expected fail-closed error when sharedindex exceeds limit, got: %v", serr)
				}
				shadowIndexMaxBytes = prevMax
			}
		})
	}
}

func TestShadowGitRelativeIndexOrderedSymlinkCSteps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	repoA := filepath.Join(root, "repoA")
	repoB := filepath.Join(root, "repoB")
	repoBSub := filepath.Join(repoB, "sub")
	for _, d := range []string{repoA, repoBSub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	linkPath := filepath.Join(repoA, "link")
	if err := os.Symlink(repoBSub, linkPath); err != nil {
		t.Skipf("symlinks unavailable on this platform/environment: %v", err)
	}

	runGitIn := func(dir string, extraEnv []string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), extraEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, err, string(out))
		}
	}
	for _, dir := range []string{repoA, repoB} {
		runGitIn(dir, nil, "init", "-b", "main")
		runGitIn(dir, nil, "config", "user.email", "test@crossverify.local")
		runGitIn(dir, nil, "config", "user.name", "CrossVerify Test")
		runGitIn(dir, nil, "config", "commit.gpgsign", "false")
		if err := os.WriteFile(filepath.Join(dir, "base.txt"), []byte("init\n"), 0o644); err != nil {
			t.Fatalf("write base.txt: %v", err)
		}
		runGitIn(dir, nil, "add", "base.txt")
		runGitIn(dir, nil, "commit", "-m", "init")
	}

	// Stage distinct files in repoA/alt.idx, repoB/alt.idx, and repoB/sub/sub.idx so the test
	// verifies exact OS-native Git parity for ordered -C symlink traversal on both POSIX and Windows.
	if err := os.WriteFile(filepath.Join(repoA, "from_repo_a.txt"), []byte("repoA staged\n"), 0o644); err != nil {
		t.Fatalf("write from_repo_a.txt: %v", err)
	}
	repoAAltIdx := filepath.Join(repoA, "alt.idx")
	runGitIn(repoA, []string{"GIT_INDEX_FILE=" + repoAAltIdx}, "read-tree", "HEAD")
	runGitIn(repoA, []string{"GIT_INDEX_FILE=" + repoAAltIdx}, "add", "from_repo_a.txt")

	if err := os.WriteFile(filepath.Join(repoB, "from_repo_b.txt"), []byte("repoB staged\n"), 0o644); err != nil {
		t.Fatalf("write from_repo_b.txt: %v", err)
	}
	repoBAltIdx := filepath.Join(repoB, "alt.idx")
	runGitIn(repoB, []string{"GIT_INDEX_FILE=" + repoBAltIdx}, "read-tree", "HEAD")
	runGitIn(repoB, []string{"GIT_INDEX_FILE=" + repoBAltIdx}, "add", "from_repo_b.txt")

	if err := os.WriteFile(filepath.Join(repoB, "from_repo_b_sub.txt"), []byte("repoB sub staged\n"), 0o644); err != nil {
		t.Fatalf("write from_repo_b_sub.txt: %v", err)
	}
	// Real Git resolves relative GIT_INDEX_FILE against the effective worktree root (repoB),
	// NOT against the subdirectory (-C link -> repoB/sub).
	repoBSubIdx := filepath.Join(repoB, "sub.idx")
	runGitIn(repoB, []string{"GIT_INDEX_FILE=" + repoBSubIdx}, "read-tree", "HEAD")
	runGitIn(repoB, []string{"GIT_INDEX_FILE=" + repoBSubIdx}, "add", "from_repo_b_sub.txt")

	// Cross-platform single-step symlink traversal: -C link + relative sub.idx -> repoB/sub.idx.
	subOpts := GitRunOptions{
		CSteps:    []string{"link"},
		IndexFile: "sub.idx",
	}
	subOut, subErrOut, subCode, subRunErr := RunHardenedGitWithOptions(ctx, repoA, subOpts, nil, "diff", "--cached", "--name-only")
	if subRunErr != nil || subCode != 0 {
		t.Fatalf("RunHardenedGitWithOptions -C link + relative sub.idx failed: code=%d err=%v stderr=%s", subCode, subRunErr, subErrOut)
	}
	if strings.TrimSpace(subOut) != "from_repo_b_sub.txt" {
		t.Fatalf("expected from_repo_b_sub.txt via -C link + relative sub.idx, got %q", subOut)
	}

	// Ordered traversal [-C link, -C ..] + relative alt.idx:
	// POSIX chdir resolves symlink first so ".." lands in repoB (from_repo_b.txt);
	// Windows SetCurrentDirectory resolves ".." lexically back to repoA (from_repo_a.txt).
	expectedFile := "from_repo_b.txt"
	expectedLiveIdx := repoBAltIdx
	if runtime.GOOS == "windows" {
		expectedFile = "from_repo_a.txt"
		expectedLiveIdx = repoAAltIdx
	}
	opts := GitRunOptions{
		CSteps:    []string{"link", ".."},
		IndexFile: "alt.idx",
	}
	sb, err := New(repoA, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	env, cleanup, _, nonGitCode, prepErr := sb.prepareIsolatedGitEnv(ctx, opts)
	if prepErr != nil || nonGitCode != 0 {
		t.Fatalf("prepareIsolatedGitEnv with symlink CSteps failed: code=%d err=%v", nonGitCode, prepErr)
	}
	defer cleanup()
	var gotIdx string
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_INDEX_FILE=") {
			gotIdx = strings.TrimPrefix(kv, "GIT_INDEX_FILE=")
		}
	}
	if gotIdx == "" || filepath.Clean(gotIdx) == filepath.Clean(expectedLiveIdx) {
		t.Fatalf("expected isolated shadow GIT_INDEX_FILE, got %q (live=%q)", gotIdx, expectedLiveIdx)
	}

	out, errOut, code, runErr := RunHardenedGitWithOptions(ctx, repoA, opts, nil, "diff", "--cached", "--name-only")
	if runErr != nil || code != 0 {
		t.Fatalf("RunHardenedGitWithOptions symlink CSteps + relative IndexFile failed: code=%d err=%v stderr=%s", code, runErr, errOut)
	}
	if strings.TrimSpace(out) != expectedFile {
		t.Fatalf("expected %s via symlink CSteps [link, ..] + relative alt.idx, got %q", expectedFile, out)
	}
}

func utf8Valid(s string) bool {
	for i := 0; i < len(s); {
		r := []rune(s[i:])[0]
		if r == 0xFFFD {
			return false
		}
		i += len(string(r))
	}
	return true
}
