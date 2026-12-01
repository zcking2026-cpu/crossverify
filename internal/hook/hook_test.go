package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/session"
	"crossverify/internal/types"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.name", "test")
	run("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	run("add", ".")
	run("commit", "-m", "initial")
	return repo
}

func TestIsGitCommitCommandDetection(t *testing.T) {
	yes := []string{
		`git commit -m "feat: x"`,
		`git add . && git commit -m "ok"`,
		`git add a.go; git commit --amend`,
		`git -C "d:\repo" commit -m "x"`,
		`git.exe commit -m "x"`,
	}
	for _, c := range yes {
		if !IsGitCommitCommand(c) {
			t.Fatalf("expected IsGitCommitCommand(%q) == true", c)
		}
	}
	no := []string{
		`git status`,
		`git diff HEAD`,
		`git log -n 5`,
		`go test ./...`,
		`echo "git commit -m test"`,
	}
	for _, c := range no {
		if IsGitCommitCommand(c) {
			t.Fatalf("expected IsGitCommitCommand(%q) == false", c)
		}
	}
}

func TestPreToolAntigravityFormatAllowDenyAndSkip(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Modify file so working tree is dirty.
	f := filepath.Join(repo, "app.go")
	if err := os.WriteFile(f, []byte("package app\n// edited\n"), 0o600); err != nil {
		t.Fatalf("edit: %v", err)
	}

	// 1. Non-commit command -> allow immediately
	inNonCommit, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "go test ./..."}},
	})
	var out, errOut bytes.Buffer
	code := RunPreTool(bytes.NewReader(inNonCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("non-commit want allow, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 2. git commit with NO PASS session -> deny (Antigravity JSON decision=deny, exit 0)
	inCommit, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git commit -m "ship"`}},
	})
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("commit without PASS want deny JSON, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 3. Save a fresh PASS session AFTER file edit -> allow!
	passTime := time.Now().UTC().Add(3 * time.Second)
	if err := store.Save(&types.Session{
		AuditID:       "aud_pass_1",
		Status:        types.JobCompleted,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     passTime,
		Reviewers:     map[string]*types.ReviewerState{},
	}); err != nil {
		t.Fatalf("Save PASS: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("commit with fresh PASS want allow, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 4. Touch file AFTER PASS timestamp -> stale PASS rejected (deny)!
	future := passTime.Add(10 * time.Second)
	if err := os.Chtimes(f, future, future); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || !strings.Contains(out.String(), "modified after") {
		t.Fatalf("commit after post-PASS edit want stale deny, got code=%d out=%q", code, out.String())
	}

	// 5. Explicit CROSSVERIFY_SKIP_HOOK=1 escape hatch in command -> allow!
	inSkip, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `CROSSVERIFY_SKIP_HOOK=1 git commit -m "skip"`}},
	})
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inSkip), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("explicit skip hatch want allow, got code=%d out=%q", code, out.String())
	}
}

func TestPreToolCodexClaudeAndGitPreCommitFormats(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// v2\n"), 0o600)

	// Claude Code / Codex Bash PreToolUse format: tool_input.command -> exit 2 + stderr on block
	inClaude, _ := json.Marshal(map[string]any{
		"tool_name":  "Bash",
		"cwd":        repo,
		"tool_input": map[string]any{"command": `git commit -m "feat"`},
	})
	var out, errOut bytes.Buffer
	code := RunPreTool(bytes.NewReader(inClaude), &out, &errOut, sessDir)
	if code != 2 || !strings.Contains(errOut.String(), "CrossVerify") {
		t.Fatalf("Claude/Codex block want exit 2 + stderr reason, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// Codex array command format: tool_input.command = ["git", "commit", "-m", "feat"]
	inCodexArr, _ := json.Marshal(map[string]any{
		"tool_name":  "shell",
		"cwd":        repo,
		"tool_input": map[string]any{"command": []string{"git", "commit", "-m", "feat"}},
	})
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCodexArr), &out, &errOut, sessDir)
	if code != 2 {
		t.Fatalf("Codex array block want exit 2, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// Git pre-commit hook without PASS -> exit 1 + stderr
	out.Reset()
	errOut.Reset()
	code = RunGitPreCommit(repo, &out, &errOut, sessDir)
	if code != 1 || !strings.Contains(errOut.String(), "CrossVerify") {
		t.Fatalf("git-pre-commit without PASS want exit 1, got code=%d err=%q", code, errOut.String())
	}

	// Save fresh PASS -> both Claude/Codex PreToolUse and git-pre-commit exit 0!
	_ = store.Save(&types.Session{
		AuditID:       "aud_pass_2",
		Status:        types.JobCompleted,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     time.Now().UTC().Add(3 * time.Second),
		Reviewers:     map[string]*types.ReviewerState{},
	})
	out.Reset()
	errOut.Reset()
	if code := RunPreTool(bytes.NewReader(inClaude), &out, &errOut, sessDir); code != 0 {
		t.Fatalf("Claude/Codex with PASS want exit 0, got code=%d err=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 0 {
		t.Fatalf("git-pre-commit with PASS want exit 0, got code=%d err=%q", code, errOut.String())
	}
}
