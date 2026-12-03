package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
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

	// Modify and stage file so commit candidate is ready.
	f := filepath.Join(repo, "app.go")
	if err := os.WriteFile(f, []byte("package app\n// edited\n"), 0o600); err != nil {
		t.Fatalf("edit: %v", err)
	}
	if out, err := exec.Command("git", "-C", repo, "add", "app.go").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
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

	// 3. Save a fresh snapshot-bound v2 PASS session AFTER file edit -> allow!
	passTime := time.Now().UTC().Add(3 * time.Second)
	sb1, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc1 := sb1.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sess1 := &persistence.Session{
		AuditID:       "aud_pass_1",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     passTime,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sess1, &gc1, gate.CurrentPolicyVersion, "digest_hook_test_1", passTime)
	if err := store.Save(sess1); err != nil {
		t.Fatalf("Save PASS: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("commit with fresh PASS want allow, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 4. Mutate file content AFTER PASS -> stale PASS rejected (deny)!
	if err := os.WriteFile(f, []byte("package app\n// edited after PASS\n"), 0o600); err != nil {
		t.Fatalf("post-PASS edit: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || !strings.Contains(out.String(), "modified after") {
		t.Fatalf("commit after post-PASS edit want stale deny, got code=%d out=%q", code, out.String())
	}

	// 5. CROSSVERIFY_SKIP_HOOK=1 MUST NEVER bypass (leading POSIX or process env)!
	inSkip, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `CROSSVERIFY_SKIP_HOOK=1 git commit -m "skip"`}},
	})
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inSkip), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("CROSSVERIFY_SKIP_HOOK=1 must NEVER bypass, got code=%d out=%q", code, out.String())
	}
	t.Setenv("CROSSVERIFY_SKIP_HOOK", "1")
	out.Reset()
	errOut.Reset()
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 1 {
		t.Fatalf("CROSSVERIFY_SKIP_HOOK=1 git-pre-commit must deny (exit 1), got code=%d err=%q", code, errOut.String())
	}

	// 6. Valid TTY/secret-verified CROSSVERIFY_OVERRIDE_TOKEN allows exact snapshot, then denies after edit!
	if out, err := exec.Command("git", "-C", repo, "add", "app.go").CombinedOutput(); err != nil {
		t.Fatalf("git add pre-override: %v\n%s", err, string(out))
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC()
	if err := session.InitHumanOverrideAuth(authPath, "human-secret-1", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, err := config.NormalizeWorkspacePath(repo)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	normGitDir, err := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath git: %v", err)
	}
	sbOvr, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gcOvr := sbOvr.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	rawTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "commit",
		Reason:              "human override verified",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		CommitBinding:       session.BuildPassBinding(&gcOvr, gate.CurrentPolicyVersion, "", now),
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}
	inOvr, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `CROSSVERIFY_OVERRIDE_TOKEN=` + rawTok + ` git commit -m "human override"`}},
	})
	out.Reset()
	errOut.Reset()
	code = RunPreToolWithOverrideAuth(bytes.NewReader(inOvr), &out, &errOut, sessDir, authPath)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("valid CROSSVERIFY_OVERRIDE_TOKEN want allow, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// Post-override workspace edit invalidates the override snapshot!
	if err := os.WriteFile(f, []byte("package app\n// edited after override\n"), 0o600); err != nil {
		t.Fatalf("post-override edit: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = RunPreToolWithOverrideAuth(bytes.NewReader(inOvr), &out, &errOut, sessDir, authPath)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("post-override edit want deny, got code=%d out=%q", code, out.String())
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
	if out, err := exec.Command("git", "-C", repo, "add", "app.go").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
	}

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

	// Save fresh snapshot-bound v2 PASS -> both Claude/Codex PreToolUse and git-pre-commit exit 0!
	sb2, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc2 := sb2.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	pass2 := time.Now().UTC().Add(3 * time.Second)
	sess2 := &persistence.Session{
		AuditID:       "aud_pass_2",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     pass2,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sess2, &gc2, gate.CurrentPolicyVersion, "digest_hook_test_2", pass2)
	if err := store.Save(sess2); err != nil {
		t.Fatalf("Save PASS 2: %v", err)
	}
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

func TestParsePreToolInputAndExplicitFormats(t *testing.T) {
	// Antigravity explicit format resolves wire protocol before reading stdin.
	_, _, isAG, code, reason := parsePreToolInput(strings.NewReader(""), PreToolFormatAntigravity)
	if !isAG || code != DenialMalformedPayload || !strings.Contains(reason, string(DenialMalformedPayload)) {
		t.Fatalf("parsePreToolInput(empty, antigravity) = (isAG=%v, code=%q, reason=%q)", isAG, code, reason)
	}

	// Claude/Codex explicit formats never switch to Antigravity wire format even when stdin contains Antigravity markers.
	agMarkedBad := `{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{}}`
	for _, fmtMode := range []PreToolFormat{PreToolFormatClaude, PreToolFormatCodex} {
		_, _, isAG, code, _ = parsePreToolInput(strings.NewReader(agMarkedBad), fmtMode)
		if isAG || code != DenialMalformedPayload {
			t.Fatalf("parsePreToolInput(agMarkedBad, %s) = (isAG=%v, code=%q), want (false, MALFORMED_PAYLOAD)", fmtMode, isAG, code)
		}
	}

	// Auto mode preserves Antigravity wire protocol when marker is present in malformed prefix, otherwise falls back to stderr.
	_, _, isAG, code, _ = parsePreToolInput(strings.NewReader(agMarkedBad), PreToolFormatAuto)
	if !isAG || code != DenialMalformedPayload {
		t.Fatalf("parsePreToolInput(agMarkedBad, auto) = (isAG=%v, code=%q), want (true, MALFORMED_PAYLOAD)", isAG, code)
	}
	_, _, isAG, code, _ = parsePreToolInput(strings.NewReader("{bad"), PreToolFormatAuto)
	if isAG || code != DenialMalformedPayload {
		t.Fatalf("parsePreToolInput({bad, auto) = (isAG=%v, code=%q), want (false, MALFORMED_PAYLOAD)", isAG, code)
	}
}
