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
