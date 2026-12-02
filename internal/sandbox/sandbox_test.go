package sandbox

import (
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

func TestRunVerifyCommandAllowlistUnavailableAndTimeoutKill(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()

	sleepCmd := []string{"sleep", "15"}
	if runtime.GOOS == "windows" {
		sleepCmd = []string{"powershell", "-NoProfile", "-Command", "Start-Sleep -Seconds 15"}
	}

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
