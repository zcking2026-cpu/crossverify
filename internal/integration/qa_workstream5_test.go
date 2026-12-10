package integration

import (
	"bufio"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/hook"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func runCodeDeliveryAuditWithMode(t *testing.T, sessDir, workspacePath string, mode types.DeliveryMode, diffBase, objective, expectedSnippet string, wantVerdict types.Verdict) *transport.AuditResponse {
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

		var roundJSON string
		if wantVerdict == types.VerdictFail {
			roundJSON = `{"verdict":"FAIL","summary":"blocking issue in app.go","derived_invariants":[{"id":"INV-1","description":"check app.go","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify app.go","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"edge case risk","evidence":"app.go:1","counterexample_or_impact":"fails on edge input","minimal_fix":"document accepted edge risk"}]}`
		} else {
			roundJSON = `{"verdict":"PASS","summary":"reviewed app.go changes","derived_invariants":[{"id":"INV-1","description":"committed code passes tests","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify app.go changes","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": roundJSON,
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
		DeliveryMode:  mode,
		DiffBase:      diffBase,
		CallerFamily:  "google",
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0, Output: "ok"},
		},
		WaitSeconds: &wait,
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(%s) failed: %v", mode, err)
	}
	if resp.Status != types.JobCompleted || resp.Verdict != wantVerdict {
		t.Fatalf("expected completed %s from StartAudit(%s), got status=%s verdict=%s resp=%+v", wantVerdict, mode, resp.Status, resp.Verdict, resp)
	}
	if !sawToolMsg.Load() || !sawExpectedSnippet.Load() {
		t.Fatalf("mock Magpie did not observe expected read_file output containing %q (sawTool=%v sawSnippet=%v)",
			expectedSnippet, sawToolMsg.Load(), sawExpectedSnippet.Load())
	}
	return resp
}

func TestE2EDeliveryCommittedRealGitLifecycle(t *testing.T) {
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
	mustGit(t, repoDir, sessDir, nil, "config", "user.name", "E2E Committed")
	mustGit(t, repoDir, sessDir, nil, "config", "user.email", "committed@example.com")
	mustGit(t, repoDir, sessDir, nil, "remote", "add", "origin", bareDir)

	appPath := filepath.Join(repoDir, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c1: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "c1")

	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c2_committed\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c2: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "c2 committed")
	c2 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")

	installGitHooks(t, filepath.Join(repoDir, ".git", "hooks"), binPath)

	// Unreviewed committed push MUST be denied.
	if out, err := runGitCmd(repoDir, sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("expected CrossVerify denial on unreviewed committed push, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, bareDir, sessDir, "refs/heads/main")

	// StartAudit(DeliveryCommitted) -> PASS -> real `git push origin main` succeeds through pre-push hook.
	resp := runCodeDeliveryAuditWithMode(t, sessDir, repoDir, types.DeliveryCommitted, "HEAD~1", "Verify committed c2 change", "c2_committed", types.VerdictPass)
	if resp.DeliveryMode != types.DeliveryCommitted {
		t.Fatalf("expected DeliveryMode=committed, got %q", resp.DeliveryMode)
	}
	mustGit(t, repoDir, sessDir, nil, "push", "origin", "main")
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/main", c2)

	// Amend commit with unreviewed edit (with --no-verify to bypass pre-commit) -> real `git push` MUST be DENIED!
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c2_amended_unreviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go amended: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "--no-verify", "--amend", "-m", "amended c2 unreviewed")
	c2Amended := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")
	if c2Amended == c2 {
		t.Fatalf("expected amended commit SHA != c2")
	}
	if out, err := runGitCmd(repoDir, sessDir, nil, "push", "--force", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("expected CrossVerify denial on push of amended commit, err=%v out=%q", err, out)
	}
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/main", c2)

	// Also verify a follow-up new unreviewed commit `c3` is denied by pre-push as well.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c3_unreviewed\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c3: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "--no-verify", "-m", "c3 unreviewed")
	if out, err := runGitCmd(repoDir, sessDir, nil, "push", "--force", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("expected CrossVerify denial on push of new commit c3, err=%v out=%q", err, out)
	}
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/main", c2)
}

func TestE2ECompiledBinaryMCPStdioSmoke(t *testing.T) {
	binPath := buildCrossverifyBinary(t)

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{
					map[string]any{"id": "claude/claude-opus-4-6"},
					map[string]any{"id": "codex/gpt-5.4"},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mock.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgYAML := "magpie:\n  base_url: " + mock.URL + "/v1\n  api_key: magpie\nmodels:\n" +
		"  - alias: claude-opus\n    family: anthropic\n    engine: magpie-api\n    model: claude/claude-opus-4-6\n" +
		"  - alias: codex-gpt\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n" +
		"  - alias: agy-gemini\n    family: google\n    engine: magpie-api\n    model: antigravity/gemini-2.5-pro\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	sessDir := t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "mcp")
	cmd.Env = sanitizedGitEnv(sessDir,
		"CROSSVERIFY_CONFIG="+cfgPath,
		"CROSSVERIFY_HOST_FAMILY=",
	)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start compiled crossverify mcp: %v", err)
	}

	writeDone := make(chan error, 1)
	go func() {
		defer close(writeDone)
		lines := []string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"antigravity","version":"1.0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"verify_models","arguments":{}}}`,
		}
		for _, ln := range lines {
			if _, werr := io.WriteString(stdinPipe, ln+"\n"); werr != nil {
				writeDone <- werr
				_ = stdinPipe.Close()
				return
			}
		}
		writeDone <- stdinPipe.Close()
	}()

	var frames []map[string]any
	scanner := bufio.NewScanner(stdoutPipe)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if uerr := json.Unmarshal([]byte(line), &m); uerr != nil {
			t.Fatalf("invalid JSON-RPC line from crossverify mcp: %q (%v)", line, uerr)
		}
		frames = append(frames, m)
	}
	if serr := scanner.Err(); serr != nil {
		t.Fatalf("read stdout from crossverify mcp: %v", serr)
	}
	if werr := <-writeDone; werr != nil {
		t.Fatalf("write stdin to crossverify mcp: %v", werr)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("crossverify mcp exited with error: %v\nstderr=%s", err, stderrBuf.String())
	}

	if len(frames) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (initialize, tools/list, verify_models), got %d: %+v", len(frames), frames)
	}

	byID := map[float64]map[string]any{}
	for _, fr := range frames {
		id, _ := fr["id"].(float64)
		byID[id] = fr
	}

	// 1. initialize
	initRes, _ := byID[1]["result"].(map[string]any)
	srvInfo, _ := initRes["serverInfo"].(map[string]any)
	if byID[1]["error"] != nil || srvInfo["name"] != "crossverify" {
		t.Fatalf("unexpected initialize response from binary: %+v", byID[1])
	}

	// 2. tools/list preserves the original 5 core tools in exact prefix order and registers all 5 additive collaboration tools (10 total).
	listRes, _ := byID[2]["result"].(map[string]any)
	rawTools, _ := listRes["tools"].([]any)
	var toolNames []string
	byToolName := map[string]map[string]any{}
	for _, rt := range rawTools {
		if tm, ok := rt.(map[string]any); ok {
			if name, ok := tm["name"].(string); ok {
				toolNames = append(toolNames, name)
				byToolName[name] = tm
			}
		}
	}
	wantCorePrefix := []string{"verify_start", "verify_status", "verify_reverify", "verify_cancel", "verify_models"}
	wantAllTools := []string{
		"verify_start",
		"verify_status",
		"verify_reverify",
		"verify_cancel",
		"verify_models",
		"verify_baseline",
		"verify_findings",
		"verify_discuss",
		"verify_decide",
		"verify_tasks",
		"verify_project",
	}
	if len(toolNames) < len(wantCorePrefix) || !slices.Equal(toolNames[:len(wantCorePrefix)], wantCorePrefix) {
		t.Fatalf("binary tools/list prefix = %v, want prefix %v", toolNames, wantCorePrefix)
	}
	if !slices.Equal(toolNames, wantAllTools) {
		t.Fatalf("binary tools/list = %v, want exact 11-tool list %v", toolNames, wantAllTools)
	}
	if len(toolNames) != len(byToolName) {
		t.Fatalf("binary tools/list contains duplicate tool names: %v", toolNames)
	}
	wantRequired := map[string][]string{
		"verify_start":    {"workspace_path", "objective"},
		"verify_status":   {"audit_id"},
		"verify_reverify": {"audit_id"},
		"verify_cancel":   {"audit_id"},
		"verify_models":   nil,
		"verify_baseline": {"action"},
		"verify_findings": {"action", "audit_id"},
		"verify_discuss":  {"action", "audit_id"},
		"verify_decide":   {"action", "audit_id"},
		"verify_tasks":    {"action", "audit_id"},
		"verify_project":  {"action", "workspace_path"},
	}
	for name, wantReq := range wantRequired {
		schema, _ := byToolName[name]["inputSchema"].(map[string]any)
		if schema == nil || schema["type"] != "object" {
			t.Fatalf("binary tools/list %s missing object inputSchema: %+v", name, byToolName[name])
		}
		var gotReq []string
		if rawReq, ok := schema["required"].([]any); ok {
			for _, item := range rawReq {
				s, ok := item.(string)
				if !ok {
					t.Fatalf("binary tools/list %s.required non-string item %T", name, item)
				}
				gotReq = append(gotReq, s)
			}
		} else if schema["required"] != nil {
			t.Fatalf("binary tools/list %s.required unexpected type %T", name, schema["required"])
		}
		if !slices.Equal(gotReq, wantReq) {
			t.Fatalf("binary tools/list %s.required = %v, want %v", name, gotReq, wantReq)
		}
	}

	// 3. verify_models
	modRes, _ := byID[3]["result"].(map[string]any)
	if modRes == nil || modRes["isError"] == true {
		t.Fatalf("verify_models failed on binary: %+v", byID[3])
	}
	contentSlice, _ := modRes["content"].([]any)
	firstText, _ := contentSlice[0].(map[string]any)["text"].(string)
	var mr transport.ModelsResponse
	if err := json.Unmarshal([]byte(firstText), &mr); err != nil {
		t.Fatalf("unmarshal verify_models text: %v (%s)", err, firstText)
	}
	if mr.HostFamily != "google" || !mr.MagpieReachable || len(mr.Models) != 3 {
		t.Fatalf("unexpected verify_models result from binary: %+v", mr)
	}
}

func TestE2ECLIApproveUnlocksRealGitHooksAndInvalidatesOnEdit(t *testing.T) {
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
	mustGit(t, repoDir, sessDir, nil, "config", "user.name", "E2E Approve")
	mustGit(t, repoDir, sessDir, nil, "config", "user.email", "approve@example.com")
	mustGit(t, repoDir, sessDir, nil, "remote", "add", "origin", bareDir)

	appPath := filepath.Join(repoDir, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c0\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c0: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "c0")
	c0 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")

	installGitHooks(t, filepath.Join(repoDir, ".git", "hooks"), binPath)

	// Stage c1 change and run audit returning FAIL.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c1_fail_approved\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c1: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	failResp := runCodeDeliveryAuditWithMode(t, sessDir, repoDir, types.DeliveryPreCommit, "", "Audit c1 expecting FAIL", "c1_fail_approved", types.VerdictFail)

	// Before approve: real git commit through installed pre-commit hook MUST fail.
	if out, err := runGitCmd(repoDir, sessDir, nil, "commit", "-m", "unapproved fail"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("expected CrossVerify denial before approve, err=%v out=%q", err, out)
	}
	if head := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD"); head != c0 {
		t.Fatalf("expected HEAD unchanged at c0 (%s), got %s", c0, head)
	}

	// Non-TTY approve MUST fail when executed via compiled binary with piped stdin.
	nonTTYCmd := exec.Command(binPath, "approve", "--id", failResp.AuditID, "--reason", "accepted edge risk")
	nonTTYCmd.Env = sanitizedGitEnv(sessDir)
	nonTTYCmd.Stdin = strings.NewReader("APPROVE\n")
	var nonTTYOut, nonTTYErr bytes.Buffer
	nonTTYCmd.Stdout = &nonTTYOut
	nonTTYCmd.Stderr = &nonTTYErr
	if err := nonTTYCmd.Run(); err == nil || !strings.Contains(nonTTYErr.String(), "TTY") {
		t.Fatalf("expected non-TTY approve rejection from compiled binary, err=%v out=%q stderr=%q", err, nonTTYOut.String(), nonTTYErr.String())
	}

	// Interactive real-terminal (PTY on Linux/macOS, ConPTY on Windows) approve using compiled binary
	// unlocks real git commit + git push through installed hooks!
	approveCode, approveOut, approveErr := runInRealTerminal(
		t,
		binPath,
		[]string{"approve", "--id", failResp.AuditID, "--reason", "accepted edge risk"},
		repoDir,
		sanitizedGitEnv(sessDir),
		[]terminalStep{{WaitFor: `Type "APPROVE" to sign off`, Input: "APPROVE"}},
	)
	if approveErr != nil {
		t.Fatalf("real-terminal approve harness failed: %v\noutput=%q", approveErr, approveOut)
	}
	if approveCode != 0 {
		t.Fatalf("compiled crossverify approve exited %d\noutput=%q", approveCode, approveOut)
	}
	if !strings.Contains(approveOut, "Approved audit "+failResp.AuditID) {
		t.Fatalf("unexpected approve terminal output: %q", approveOut)
	}

	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "approved c1")
	c1 := mustGit(t, repoDir, sessDir, nil, "rev-parse", "HEAD")
	if c1 == c0 {
		t.Fatalf("expected new commit c1 != c0 (%s)", c0)
	}
	mustGit(t, repoDir, sessDir, nil, "push", "origin", "main")
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/main", c1)

	// Post-edit mutation invalidates human approval on BOTH real pre-commit and real pre-push!
	if err := os.WriteFile(appPath, []byte("package app\nfunc Hello() string { return \"c2_mutated_after_approve\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go c2: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	if outCmd, err := runGitCmd(repoDir, sessDir, nil, "commit", "-m", "post-approve edit"); err == nil || !strings.Contains(outCmd, "CrossVerify") {
		t.Fatalf("expected post-approve edit pre-commit denial, err=%v out=%q", err, outCmd)
	}
	mustGit(t, repoDir, sessDir, nil, "commit", "--no-verify", "-m", "bypass local hook for push check")
	if outCmd, err := runGitCmd(repoDir, sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(outCmd, "CrossVerify") {
		t.Fatalf("expected post-approve edit pre-push denial, err=%v out=%q", err, outCmd)
	}
	assertBareRemoteRefEquals(t, bareDir, sessDir, "refs/heads/main", c1)
}

type blockingHelperEngine struct {
	store *session.Store
}

func (b *blockingHelperEngine) Kind() string { return "magpie-api" }
func (b *blockingHelperEngine) Health(context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true}
}
func (b *blockingHelperEngine) RunRound(ctx context.Context, req engine.RoundRequest, _ engine.ProgressCallback) (engine.RoundOutcome, error) {
	sess, err := b.store.Load(req.AuditID)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	if sess.Status != types.JobRunning || sess.OwnerPID != os.Getpid() {
		return engine.RoundOutcome{}, fmt.Errorf("expected JobRunning owned by pid %d, got status=%s pid=%d", os.Getpid(), sess.Status, sess.OwnerPID)
	}
	// Signal deterministic readiness on stdout strictly AFTER confirming persisted JobRunning ownership on disk.
	if _, err := fmt.Fprintf(os.Stdout, "READY:%s\n", req.AuditID); err != nil {
		return engine.RoundOutcome{}, err
	}
	<-ctx.Done()
	return engine.RoundOutcome{}, ctx.Err()
}

func TestHelperCrashAuditSubprocess(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_CRASH_SUBPROC") != "1" {
		return
	}
	sessDir := os.Getenv("CROSSVERIFY_TEST_CRASH_SESS_DIR")
	ws := os.Getenv("CROSSVERIFY_TEST_CRASH_WS")

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("helper NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(&blockingHelperEngine{store: store})
	svc := orchestrator.New(cfg, store, reg, pb)

	wait := 30
	_, err = svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "Subprocess crash recovery test",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0, Output: "ok"}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil {
		t.Fatalf("helper StartAudit returned before kill: %v", err)
	}
}

type staticPassEngine struct{}

func (s *staticPassEngine) Kind() string { return "magpie-api" }
func (s *staticPassEngine) Health(context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true}
}
func (s *staticPassEngine) RunRound(ctx context.Context, req engine.RoundRequest, _ engine.ProgressCallback) (engine.RoundOutcome, error) {
	_, evs, err := req.Sandbox.ExecuteToolWithEvidence(ctx, "read_file", `{"path":"app.go"}`)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	res := &types.RoundResult{
		Verdict:            types.VerdictPass,
		Summary:            "clean after recovery",
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Recover audit", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var cited []string
	if req.Validator != nil {
		vr := req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(raw),
			Evidence:         evs,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("staticPassEngine output rejected by validator: %s", vr.RetryPrompt)
		}
		cited = vr.CitedWorkspacePaths
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(raw),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     evs,
		CitedWorkspacePaths:   cited,
	}, nil
}

func TestE2ERealSubprocessKillCrashRecovery(t *testing.T) {
	sessDir := t.TempDir()
	ws := t.TempDir()

	mustGit(t, ws, sessDir, nil, "init", "-b", "main")
	mustGit(t, ws, sessDir, nil, "config", "user.name", "Crash Test")
	mustGit(t, ws, sessDir, nil, "config", "user.email", "crash@example.com")
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc CrashTest() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	mustGit(t, ws, sessDir, nil, "add", "app.go")
	mustGit(t, ws, sessDir, nil, "commit", "-m", "init")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHelperCrashAuditSubprocess$")
	cmd.Env = append(os.Environ(),
		"CROSSVERIFY_TEST_CRASH_SUBPROC=1",
		"CROSSVERIFY_TEST_CRASH_SESS_DIR="+sessDir,
		"CROSSVERIFY_TEST_CRASH_WS="+ws,
	)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start crash subprocess: %v", err)
	}

	type readySignal struct {
		auditID string
		output  string
		err     error
	}
	readyCh := make(chan readySignal, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		scanner := bufio.NewScanner(stdoutPipe)
		var lines []string
		found := false
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			lines = append(lines, line)
			if !found && strings.HasPrefix(line, "READY:") {
				id := strings.TrimSpace(strings.TrimPrefix(line, "READY:"))
				if id != "" {
					found = true
					readyCh <- readySignal{auditID: id, output: strings.Join(lines, "\n")}
				}
			}
		}
		if !found {
			readyCh <- readySignal{output: strings.Join(lines, "\n"), err: scanner.Err()}
		}
	}()

	killed := false
	t.Cleanup(func() {
		if !killed && cmd.Process != nil {
			_ = cmd.Process.Kill()
			<-readerDone
			_ = cmd.Wait()
		}
	})

	var auditID string
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case sig := <-readyCh:
		if sig.auditID == "" {
			_ = cmd.Process.Kill()
			<-readerDone
			waitErr := cmd.Wait()
			killed = true
			t.Fatalf("crash subprocess exited before writing READY:<auditID> (scanErr=%v waitErr=%v output=%q)", sig.err, waitErr, sig.output)
		}
		auditID = sig.auditID
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-readerDone
		_ = cmd.Wait()
		killed = true
		t.Fatalf("crash subprocess never wrote READY:<auditID> within 10s")
	}

	if err := cmd.Process.Kill(); err != nil {
		<-readerDone
		_ = cmd.Wait()
		killed = true
		t.Fatalf("Process.Kill: %v", err)
	}
	<-readerDone
	_ = cmd.Wait()
	killed = true

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("parent NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(&staticPassEngine{})
	svc := orchestrator.New(cfg, store, reg, pb)

	stResp, err := svc.GetStatus(context.Background(), auditID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus after kill: %v", err)
	}
	if stResp.Status != types.JobInterrupted {
		t.Fatalf("expected JobInterrupted from GetStatus after kill, got %+v", stResp)
	}

	persisted, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("store.Load after GetStatus: %v", err)
	}
	if persisted.Status != types.JobInterrupted || persisted.Progress.Status != types.JobInterrupted ||
		persisted.ActiveAttempt != nil || len(persisted.AttemptLog) != 1 || persisted.AttemptLog[0].Status != string(types.JobInterrupted) {
		t.Fatalf("expected persisted JobInterrupted + Progress.Status=JobInterrupted + finalized AttemptLog, got status=%s progress=%+v active=%+v log=%+v",
			persisted.Status, persisted.Progress, persisted.ActiveAttempt, persisted.AttemptLog)
	}

	wait := 15
	revResp, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            auditID,
		AuthorResponse:     "Recover after process kill",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0, Output: "ok"}},
		WaitSeconds:        &wait,
	}, nil)
	if err != nil {
		t.Fatalf("Reverify after kill: %v", err)
	}
	if revResp.Status != types.JobCompleted || revResp.Verdict != types.VerdictPass {
		t.Fatalf("expected Reverify recovery to complete PASS, got %+v", revResp)
	}
}

func TestE2ESubmoduleGitlinkChangeInvalidatesPass(t *testing.T) {
	binPath := buildCrossverifyBinary(t)
	root := t.TempDir()
	subBare := filepath.Join(root, "sub-remote.git")
	subSeed := filepath.Join(root, "sub-seed")
	superBare := filepath.Join(root, "super-remote.git")
	superRepo := filepath.Join(root, "super")
	sessDir := t.TempDir()

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	for _, d := range []string{subBare, subSeed, superBare, superRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	mustGit(t, subBare, sessDir, nil, "init", "--bare")
	mustGit(t, subBare, sessDir, nil, "symbolic-ref", "HEAD", "refs/heads/main")
	mustGit(t, subSeed, sessDir, nil, "init", "-b", "main")
	mustGit(t, subSeed, sessDir, nil, "config", "user.name", "Sub Tester")
	mustGit(t, subSeed, sessDir, nil, "config", "user.email", "sub@example.com")
	if err := os.WriteFile(filepath.Join(subSeed, "lib.go"), []byte("package lib\nfunc V() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write sub lib.go: %v", err)
	}
	mustGit(t, subSeed, sessDir, nil, "add", "lib.go")
	mustGit(t, subSeed, sessDir, nil, "commit", "-m", "sub v1")
	mustGit(t, subSeed, sessDir, nil, "remote", "add", "origin", subBare)
	mustGit(t, subSeed, sessDir, nil, "push", "origin", "main")

	mustGit(t, superBare, sessDir, nil, "init", "--bare")
	mustGit(t, superRepo, sessDir, nil, "init", "-b", "main")
	mustGit(t, superRepo, sessDir, nil, "config", "user.name", "Super Tester")
	mustGit(t, superRepo, sessDir, nil, "config", "user.email", "super@example.com")
	mustGit(t, superRepo, sessDir, nil, "remote", "add", "origin", superBare)

	appPath := filepath.Join(superRepo, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Super() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write super app.go: %v", err)
	}
	mustGit(t, superRepo, sessDir, nil, "add", "app.go")
	mustGit(t, superRepo, sessDir, nil, "-c", "protocol.file.allow=always", "submodule", "add", subBare, "submod")
	mustGit(t, superRepo, sessDir, nil, "commit", "-m", "init super with submod")

	installGitHooks(t, filepath.Join(superRepo, ".git", "hooks"), binPath)

	// Stage a reviewed superproject app.go edit and achieve PASS.
	if err := os.WriteFile(appPath, []byte("package app\nfunc Super() int { return 2 }\n"), 0o600); err != nil {
		t.Fatalf("write super app.go v2: %v", err)
	}
	mustGit(t, superRepo, sessDir, nil, "add", "app.go")
	runCodeDeliveryPreCommitAudit(t, sessDir, superRepo, "Verify superproject change with submodule", "return 2")

	// Sanity check: Authorizer allows before submodule gitlink mutation.
	auth := hook.NewAuthorizer(sessDir)
	if dec := auth.AuthorizeDelivery(hook.DeliveryRequest{
		Action:  hook.DeliveryCommit,
		WorkDir: superRepo,
		Now:     time.Now().UTC(),
	}); !dec.Allowed {
		t.Fatalf("expected AuthorizeDelivery(commit) to allow before submodule pointer change, got %+v", dec)
	}

	// Advance submodule commit and stage updated 160000 gitlink pointer in superproject AFTER PASS!
	subWork := filepath.Join(superRepo, "submod")
	mustGit(t, subWork, sessDir, nil, "config", "user.name", "Sub Tester")
	mustGit(t, subWork, sessDir, nil, "config", "user.email", "sub@example.com")
	if err := os.WriteFile(filepath.Join(subWork, "lib.go"), []byte("package lib\nfunc V() int { return 2 }\n"), 0o600); err != nil {
		t.Fatalf("write sub lib.go v2: %v", err)
	}
	mustGit(t, subWork, sessDir, nil, "add", "lib.go")
	mustGit(t, subWork, sessDir, nil, "commit", "-m", "sub v2")
	mustGit(t, superRepo, sessDir, nil, "add", "submod")

	// Authorizer AND real pre-commit hook MUST deny due to modified `submod` gitlink!
	if dec := auth.AuthorizeDelivery(hook.DeliveryRequest{
		Action:  hook.DeliveryCommit,
		WorkDir: superRepo,
		Now:     time.Now().UTC(),
	}); dec.Allowed || !strings.Contains(dec.Reason, "submod") {
		t.Fatalf("expected AuthorizeDelivery(commit) denial citing submod, got %+v", dec)
	}
	if out, err := runGitCmd(superRepo, sessDir, nil, "commit", "-m", "unreviewed submod bump"); err == nil || !strings.Contains(out, "CrossVerify") || !strings.Contains(out, "submod") {
		t.Fatalf("expected real pre-commit hook denial citing CrossVerify & submod, err=%v out=%q", err, out)
	}

	// Even if committed with --no-verify, real pre-push hook MUST deny the new gitlink tree!
	mustGit(t, superRepo, sessDir, nil, "commit", "--no-verify", "-m", "unreviewed submod bump")
	if out, err := runGitCmd(superRepo, sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
		t.Fatalf("expected real pre-push hook denial after submod gitlink change, err=%v out=%q", err, out)
	}
	assertBareRemoteRefMissing(t, superBare, sessDir, "refs/heads/main")
}

type stressReaderWriterEngine struct{}

func (e *stressReaderWriterEngine) Kind() string { return "magpie-api" }
func (e *stressReaderWriterEngine) Health(context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true}
}
func (e *stressReaderWriterEngine) RunRound(ctx context.Context, req engine.RoundRequest, _ engine.ProgressCallback) (engine.RoundOutcome, error) {
	_, evs, err := req.Sandbox.ExecuteToolWithEvidence(ctx, "read_file", `{"path":"app.go"}`)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var res *types.RoundResult
	if req.Round == 1 {
		res = &types.RoundResult{
			Verdict:            types.VerdictFail,
			Summary:            "stress round 1 fail",
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Stress", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{{
				ID:                     "F-001",
				Stage:                  2,
				Severity:               types.SeverityHigh,
				Status:                 types.StatusOpen,
				Location:               "app.go:1",
				Summary:                "stress finding",
				Evidence:               "app.go:1",
				CounterexampleOrImpact: "impact",
			}},
		}
	} else {
		res = &types.RoundResult{
			Verdict:            types.VerdictPass,
			Summary:            "stress round 2 pass",
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Stress", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{{
				ID:                     "F-001",
				Stage:                  2,
				Severity:               types.SeverityHigh,
				Status:                 types.StatusFixed,
				Location:               "app.go:1",
				Summary:                "stress finding fixed",
				Evidence:               "app.go:1",
				CounterexampleOrImpact: "resolved",
			}},
		}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var cited []string
	if req.Validator != nil {
		vr := req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(raw),
			Evidence:         evs,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("stressReaderWriterEngine output rejected by validator: %s", vr.RetryPrompt)
		}
		cited = vr.CitedWorkspacePaths
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(raw),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     evs,
		CitedWorkspacePaths:   cited,
	}, nil
}

func TestConcurrencyHookAuthorizerVsActiveOrchestratorWriters(t *testing.T) {
	sessDir := t.TempDir()
	repoDir := t.TempDir()

	mustGit(t, repoDir, sessDir, nil, "init", "-b", "main")
	mustGit(t, repoDir, sessDir, nil, "config", "user.name", "Stress Tester")
	mustGit(t, repoDir, sessDir, nil, "config", "user.email", "stress@example.com")
	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package app\nfunc Stress() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	mustGit(t, repoDir, sessDir, nil, "add", "app.go")
	mustGit(t, repoDir, sessDir, nil, "commit", "-m", "initial")

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(&stressReaderWriterEngine{})
	svc := orchestrator.New(cfg, store, reg, pb)

	const numWriters = 3
	const cyclesPerWriter = 2
	const numReaders = 4

	var writersWG sync.WaitGroup
	var readersWG sync.WaitGroup
	var readsCompleted atomic.Int64
	stopReaders := make(chan struct{})
	errCh := make(chan error, 64)
	auth := hook.NewAuthorizer(sessDir)

	for r := 0; r < numReaders; r++ {
		readersWG.Add(1)
		go func(readerID int) {
			defer readersWG.Done()
			for i := 0; ; i++ {
				select {
				case <-stopReaders:
					return
				default:
				}
				act := hook.DeliveryCommit
				var refs []string
				if i%2 == 1 {
					act = hook.DeliveryPush
					refs = []string{"HEAD"}
				}
				dec := auth.AuthorizeDelivery(hook.DeliveryRequest{
					Action:     act,
					WorkDir:    repoDir,
					TargetRefs: refs,
					Now:        time.Now().UTC(),
				})
				readsCompleted.Add(1)
				if !dec.Allowed && dec.Code != hook.DenialNoValidPass && dec.Code != hook.DenialRefMismatch && dec.Code != hook.DenialSnapshotMismatch {
					errCh <- fmt.Errorf("reader %d unexpected denial code=%s reason=%q", readerID, dec.Code, dec.Reason)
					return
				}
				select {
				case <-stopReaders:
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		}(r)
	}

	wait := 15
	for w := 0; w < numWriters; w++ {
		writersWG.Add(1)
		go func(writerID int) {
			defer writersWG.Done()
			for c := 0; c < cyclesPerWriter; c++ {
				r1, serr := svc.StartAudit(context.Background(), transport.StartAuditRequest{
					WorkspacePath:      repoDir,
					Objective:          fmt.Sprintf("Writer %d cycle %d", writerID, c),
					AuditType:          types.AuditCodeDelivery,
					DeliveryMode:       types.DeliveryPreCommit,
					CallerFamily:       "google",
					HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
					WaitSeconds:        &wait,
				}, "", nil)
				if serr != nil {
					errCh <- fmt.Errorf("writer %d cycle %d StartAudit: %w", writerID, c, serr)
					return
				}
				if r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
					errCh <- fmt.Errorf("writer %d cycle %d StartAudit expected completed/FAIL, got %+v", writerID, c, r1)
					return
				}

				r2, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
					AuditID:            r1.AuditID,
					AuthorResponse:     "fixed F-001",
					HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
					WaitSeconds:        &wait,
				}, nil)
				if rerr != nil {
					errCh <- fmt.Errorf("writer %d cycle %d Reverify: %w", writerID, c, rerr)
					return
				}
				if r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
					errCh <- fmt.Errorf("writer %d cycle %d Reverify expected completed/PASS, got %+v", writerID, c, r2)
					return
				}
			}
		}(w)
	}

	writersWG.Wait()
	close(stopReaders)
	readersWG.Wait()
	close(errCh)

	for e := range errCh {
		t.Fatal(e)
	}
	if readsCompleted.Load() < 8 {
		t.Fatalf("expected >= 8 concurrent AuthorizeDelivery reads, got %d", readsCompleted.Load())
	}

	for _, act := range []hook.DeliveryAction{hook.DeliveryCommit, hook.DeliveryPush} {
		var refs []string
		if act == hook.DeliveryPush {
			refs = []string{"HEAD"}
		}
		dec := auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action:     act,
			WorkDir:    repoDir,
			TargetRefs: refs,
			Now:        time.Now().UTC(),
		})
		if !dec.Allowed {
			t.Fatalf("expected final AuthorizeDelivery(%s) to allow after PASS writers completed, got %+v", act, dec)
		}
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount() = %d, want 0", got)
	}
}
