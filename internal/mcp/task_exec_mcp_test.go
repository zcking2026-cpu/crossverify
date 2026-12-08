package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type taskExecMCPFixture struct {
	harness      *rawMCPHarness
	sessionsDir  string
	ws           string
	origAppBytes []byte
	auditID      string
	task         types.ImprovementTask
	nextID       int
}

func (f *taskExecMCPFixture) allocID() int {
	f.nextID++
	return f.nextID
}

func setupTaskExecMCPFixture(t *testing.T, operatorMode string, allowWrites bool) *taskExecMCPFixture {
	return setupTaskExecMCPFixtureWithApproval(t, operatorMode, allowWrites, false)
}

func setupTaskExecMCPFixtureWithApproval(t *testing.T, operatorMode string, allowWrites bool, requireTaskApproval bool) *taskExecMCPFixture {
	t.Helper()
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	ws := t.TempDir()
	origApp := []byte("package app\n\nfunc Run() string {\n\treturn \"bug_v1\"\n}\n")
	if err := os.WriteFile(filepath.Join(ws, "app.go"), origApp, 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	sessionsDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Autonomy.Mode = operatorMode
	cfg.Autonomy.AllowWrites = allowWrites
	if requireTaskApproval {
		v := true
		cfg.Autonomy.RequireTaskApproval = &v
	}
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}

	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 5)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Run returns buggy sentinel bug_v1",
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Run must return fixed_v2", SourceRef: "app.go:3"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Fix Run return value", Status: "MISSING", Evidence: "app.go:3-5"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:                     "F-001",
					Stage:                  2,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "app.go:3-5",
					Summary:                "Run returns bug_v1 instead of fixed_v2",
					Evidence:               "return \"bug_v1\"",
					CounterexampleOrImpact: "Callers receive stale bug_v1 output",
					MinimalFix:             "Return fixed_v2 in Run",
				}},
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
		},
	}

	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, pb)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-task-exec"))

	f := &taskExecMCPFixture{
		harness:      h,
		sessionsDir:  sessionsDir,
		ws:           ws,
		origAppBytes: origApp,
	}

	// 1. JSON-RPC initialize handshake over stdio.
	initID := f.allocID()
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      initID,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2024-11-05",
			"clientInfo":      map[string]any{"name": "claude-code", "version": "1.0.0"},
		},
	})
	initResp, ok := h.readFrame(t)
	if !ok || initResp.Raw["error"] != nil {
		t.Fatalf("initialize failed: ok=%v frame=%+v", ok, initResp)
	}

	// 2. Start initial audit via verify_start.
	startFrame := callMCPToolSync(t, h, f.allocID(), "verify_start", map[string]any{
		"workspace_path": ws,
		"objective":      "Verify app.go Run return value",
		"audit_type":     "general_artifact",
		"artifact_paths": []string{"app.go"},
		"caller_family":  "anthropic",
		"models":         []string{"codex-gpt"},
		"wait_seconds":   10,
	})
	startResp := parseAuditResp(t, startFrame.Raw)
	if startResp.AuditID == "" || startResp.Verdict != types.VerdictFail {
		t.Fatalf("unexpected verify_start response: %+v", startResp)
	}
	f.auditID = startResp.AuditID

	// 3. Record ACCEPT decision via verify_decide.
	decFrame := callMCPToolSync(t, h, f.allocID(), "verify_decide", map[string]any{
		"action":      "record",
		"audit_id":    f.auditID,
		"finding_ids": []string{"F-001"},
		"outcome":     "ACCEPT",
		"rationale":   "Accept F-001 to fix Run return value",
	})
	decResp, _ := parseDecideResp(t, decFrame.Raw)
	if decResp.Decision == nil {
		t.Fatalf("verify_decide returned nil decision: %+v", decResp)
	}

	// 4. Create improvement task via verify_tasks(create).
	createFrame := callMCPToolSync(t, h, f.allocID(), "verify_tasks", map[string]any{
		"action":            "create",
		"audit_id":          f.auditID,
		"title":             "Fix Run return value in app.go",
		"decision_id":       decResp.Decision.ID,
		"finding_ids":       []string{"F-001"},
		"affected_files":    []string{"app.go"},
		"verification_mode": "independent_review_only",
	})
	createResp, _ := parseTasksResp(t, createFrame.Raw)
	if createResp.Task == nil || createResp.Task.ID == "" {
		t.Fatalf("verify_tasks(create) returned nil task: %+v", createResp)
	}
	f.task = *createResp.Task
	return f
}

func assertWorkspaceUntouched(t *testing.T, ws string, wantAppBytes []byte) {
	t.Helper()
	entries, err := os.ReadDir(ws)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", ws, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"app.go"}) {
		t.Fatalf("workspace directory entries changed: got %v, want [app.go]", names)
	}
	gotBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("ReadFile(app.go): %v", err)
	}
	if string(gotBytes) != string(wantAppBytes) {
		t.Fatalf("workspace app.go modified unexpectedly:\ngot:  %q\nwant: %q", string(gotBytes), string(wantAppBytes))
	}
}

func assertNoExecDirsCreated(t *testing.T, sessionsDir string) {
	t.Helper()
	for _, sub := range []string{"locks", "approvals"} {
		if _, err := os.Stat(filepath.Join(sessionsDir, sub)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s directory state in %s: stat err=%v", sub, sessionsDir, err)
		}
	}
}

func TestMCPVerifyTasksPlanReadOnlyAndExecuteSecurity(t *testing.T) {
	patchEdits := []map[string]any{{
		"path":    "app.go",
		"action":  "modify",
		"content": "package app\n\nfunc Run() string {\n\treturn \"fixed_v2\"\n}\n",
	}}

	t.Run("plan_read_only_and_execute_denied_in_advisory_mode", func(t *testing.T) {
		// Even if operator allow_writes=true, advisory ceiling must fail closed on execute.
		f := setupTaskExecMCPFixture(t, config.AutonomyModeAdvisory, true)

		planFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", map[string]any{
			"action":                   "plan",
			"audit_id":                 f.auditID,
			"task_id":                  f.task.ID,
			"expected_revision":        f.task.Revision,
			"edits":                    patchEdits,
			"max_diagnosis_iterations": 1,
			"autonomy_mode":            "autonomous",
			"reason":                   "Plan read-only patch over MCP",
		})
		planResp, _ := parseTasksResp(t, planFrame.Raw)
		if planResp.Task == nil || planResp.ExecutionPlan == nil || planResp.ActiveExecution == nil {
			t.Fatalf("verify_tasks(plan) missing plan/active_execution: %+v", planResp)
		}
		if planResp.ActiveExecution.Status != types.TaskExecPlanned {
			t.Fatalf("ActiveExecution.Status = %q, want %q", planResp.ActiveExecution.Status, types.TaskExecPlanned)
		}
		if planResp.ActiveExecution.AutonomyMode != config.AutonomyModeAdvisory {
			t.Fatalf("MCP plan escalated autonomy ceiling: got %q, want %q", planResp.ActiveExecution.AutonomyMode, config.AutonomyModeAdvisory)
		}
		if !slices.Equal(planResp.ExecutionPlan.TargetPaths, []string{"app.go"}) || len(planResp.ExecutionPlan.Edits) != 1 {
			t.Fatalf("unexpected ExecutionPlan contents: %+v", planResp.ExecutionPlan)
		}
		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)

		// Execute over MCP must fail closed in advisory mode for every requested autonomy_mode including "autonomous".
		for _, reqMode := range []string{"", "advisory", "collaborative", "autonomous"} {
			args := map[string]any{
				"action":            "execute",
				"audit_id":          f.auditID,
				"task_id":           planResp.Task.ID,
				"expected_revision": planResp.Task.Revision,
			}
			if reqMode != "" {
				args["autonomy_mode"] = reqMode
			}
			execFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", args)
			assertMCPToolErrorContains(t, execFrame.Raw, "advisory_execute_"+reqMode, "advisory")
		}

		// MCP cannot self-approve or self-confirm tasks.
		for _, forbiddenAction := range []string{"approve", "confirm"} {
			badFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", map[string]any{
				"action":   forbiddenAction,
				"audit_id": f.auditID,
				"task_id":  planResp.Task.ID,
			})
			assertMCPToolErrorContains(t, badFrame.Raw, "forbidden_action_"+forbiddenAction, "unsupported verify_tasks action")
		}

		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)
	})

	t.Run("execute_denied_when_allow_writes_false", func(t *testing.T) {
		f := setupTaskExecMCPFixture(t, config.AutonomyModeAutonomous, false)

		planFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", map[string]any{
			"action":            "plan",
			"audit_id":          f.auditID,
			"task_id":           f.task.ID,
			"expected_revision": f.task.Revision,
			"edits":             patchEdits,
			"reason":            "Plan read-only patch with allow_writes=false",
		})
		planResp, _ := parseTasksResp(t, planFrame.Raw)
		if planResp.ActiveExecution == nil || planResp.ActiveExecution.Status != types.TaskExecPlanned {
			t.Fatalf("verify_tasks(plan) unexpected response: %+v", planResp)
		}
		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)

		for _, reqMode := range []string{"", "collaborative", "autonomous"} {
			args := map[string]any{
				"action":            "execute",
				"audit_id":          f.auditID,
				"task_id":           planResp.Task.ID,
				"expected_revision": planResp.Task.Revision,
				"edits":             patchEdits,
			}
			if reqMode != "" {
				args["autonomy_mode"] = reqMode
			}
			execFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", args)
			assertMCPToolErrorContains(t, execFrame.Raw, "allow_writes_false_"+reqMode, "allow_writes")
		}

		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)
	})

	t.Run("collaborative_missing_approval_and_cannot_escalate_to_autonomous", func(t *testing.T) {
		f := setupTaskExecMCPFixtureWithApproval(t, config.AutonomyModeCollaborative, true, true)

		// Passing autonomy_mode="autonomous" in plan must clamp to operator "collaborative" ceiling.
		planFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", map[string]any{
			"action":            "plan",
			"audit_id":          f.auditID,
			"task_id":           f.task.ID,
			"expected_revision": f.task.Revision,
			"edits":             patchEdits,
			"autonomy_mode":     "autonomous",
			"reason":            "Plan collaborative task while probing autonomous escalation",
		})
		planResp, _ := parseTasksResp(t, planFrame.Raw)
		if planResp.ActiveExecution == nil || planResp.ActiveExecution.Status != types.TaskExecPlanned {
			t.Fatalf("verify_tasks(plan) unexpected response: %+v", planResp)
		}
		if planResp.ActiveExecution.AutonomyMode != config.AutonomyModeCollaborative {
			t.Fatalf("MCP plan escalated collaborative ceiling: got %q, want %q", planResp.ActiveExecution.AutonomyMode, config.AutonomyModeCollaborative)
		}
		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)

		// Without out-of-band TaskApprovalRecord, execute MUST fail closed even when MCP sends autonomy_mode="autonomous".
		for _, reqMode := range []string{"", "collaborative", "autonomous"} {
			args := map[string]any{
				"action":            "execute",
				"audit_id":          f.auditID,
				"task_id":           planResp.Task.ID,
				"expected_revision": planResp.Task.Revision,
				"edits":             patchEdits,
			}
			if reqMode != "" {
				args["autonomy_mode"] = reqMode
			}
			execFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", args)
			assertMCPToolErrorContains(t, execFrame.Raw, "collaborative_no_approval_"+reqMode, "collaborative task approval required")
			assertMCPToolErrorContains(t, execFrame.Raw, "collaborative_cli_hint_"+reqMode, "crossverify tasks approve")
		}

		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)
	})

	t.Run("tighten_only_request_from_autonomous_operator_fails_closed", func(t *testing.T) {
		f := setupTaskExecMCPFixtureWithApproval(t, config.AutonomyModeAutonomous, true, true)

		// Tightening autonomous -> advisory rejects writes immediately.
		advFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", map[string]any{
			"action":            "execute",
			"audit_id":          f.auditID,
			"task_id":           f.task.ID,
			"expected_revision": f.task.Revision,
			"edits":             patchEdits,
			"autonomy_mode":     "advisory",
		})
		assertMCPToolErrorContains(t, advFrame.Raw, "tighten_to_advisory", "advisory")

		// Tightening autonomous -> collaborative requires out-of-band TaskApprovalRecord.
		collabFrame := callMCPToolSync(t, f.harness, f.allocID(), "verify_tasks", map[string]any{
			"action":            "execute",
			"audit_id":          f.auditID,
			"task_id":           f.task.ID,
			"expected_revision": f.task.Revision,
			"edits":             patchEdits,
			"autonomy_mode":     "collaborative",
		})
		assertMCPToolErrorContains(t, collabFrame.Raw, "tighten_to_collaborative", "collaborative task approval required")

		assertWorkspaceUntouched(t, f.ws, f.origAppBytes)
		assertNoExecDirsCreated(t, f.sessionsDir)
	})

	t.Run("tools_list_documents_write_gate_and_non_escalation", func(t *testing.T) {
		f := setupTaskExecMCPFixture(t, config.AutonomyModeCollaborative, false)

		reqID := f.allocID()
		f.harness.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      reqID,
			"method":  "tools/list",
		})
		resp, ok := f.harness.readFrame(t)
		if !ok || resp.Raw["error"] != nil {
			t.Fatalf("tools/list failed: ok=%v frame=%+v", ok, resp)
		}
		resMap, _ := resp.Raw["result"].(map[string]any)
		rawTools, _ := resMap["tools"].([]any)
		if len(rawTools) != 11 {
			t.Fatalf("tools/list count = %d, want 11", len(rawTools))
		}
		var desc string
		for _, rt := range rawTools {
			tm, _ := rt.(map[string]any)
			if tm["name"] == "verify_tasks" {
				desc, _ = tm["description"].(string)
				break
			}
		}
		for _, needle := range []string{
			"plan", "execute", "pause", "resume", "rollback",
			"autonomy.allow_writes=true",
			"crossverify tasks approve|confirm",
			"cannot approve tasks",
			"escalate autonomy",
			"Git delivery authorization",
		} {
			if !strings.Contains(desc, needle) {
				t.Fatalf("verify_tasks description missing %q:\n%s", needle, desc)
			}
		}
	})
}

func TestHelperMCPStagedFailSecret(t *testing.T) {
	if os.Getenv("GO_WANT_MCP_STAGED_FAIL") != "1" {
		return
	}
	fmt.Fprintln(os.Stderr, "FAIL unit_fail: auth token sk-proj-MCPStagedSecretToken1234567890ABCD failed Authorization: Bearer SecretMCPBearer987654321")
	os.Exit(1)
}

func TestMCPVerifyTasksExecuteFailurePreservesStructuredDiagnosticsAndRedactsSecrets(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("GO_WANT_MCP_STAGED_FAIL", "1")

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ws := t.TempDir()
	origApp := []byte("package app\n\nfunc Run() string {\n\treturn \"bug_v1\"\n}\n")
	if err := os.WriteFile(filepath.Join(ws, "app.go"), origApp, 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	canonWS, _, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	sessionsDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cfg.Projects = map[string]config.ProjectConfig{
		canonWS: {
			VerifyCommands: map[string]types.VerifyCommand{
				"unit_fail": {
					Cmd:            []string{exePath, "-test.run=^TestHelperMCPStagedFailSecret$"},
					TimeoutSeconds: 15,
					ExecutionSafe:  true,
				},
			},
		},
	}
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}

	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 5)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Run returns buggy sentinel bug_v1",
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Run must return fixed_v2", SourceRef: "app.go:3"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Fix Run return value", Status: "MISSING", Evidence: "app.go:3-5"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:                     "F-001",
					Stage:                  2,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "app.go:3-5",
					Summary:                "Run returns bug_v1 instead of fixed_v2",
					Evidence:               "return \"bug_v1\"",
					CounterexampleOrImpact: "Callers receive stale bug_v1 output",
					MinimalFix:             "Return fixed_v2 in Run",
				}},
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
		},
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, pb)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-task-exec-diag"))

	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2024-11-05",
			"clientInfo":      map[string]any{"name": "claude-code", "version": "1.0.0"},
		},
	})
	if initResp, ok := h.readFrame(t); !ok || initResp.Raw["error"] != nil {
		t.Fatalf("initialize failed: ok=%v frame=%+v", ok, initResp)
	}

	startFrame := callMCPToolSync(t, h, 2, "verify_start", map[string]any{
		"workspace_path": ws,
		"objective":      "Verify app.go Run return value",
		"audit_type":     "general_artifact",
		"artifact_paths": []string{"app.go"},
		"caller_family":  "anthropic",
		"models":         []string{"codex-gpt"},
		"wait_seconds":   10,
	})
	startResp := parseAuditResp(t, startFrame.Raw)

	decFrame := callMCPToolSync(t, h, 3, "verify_decide", map[string]any{
		"action":      "record",
		"audit_id":    startResp.AuditID,
		"finding_ids": []string{"F-001"},
		"outcome":     "ACCEPT",
		"rationale":   "Accept F-001 to fix Run return value",
	})
	decResp, _ := parseDecideResp(t, decFrame.Raw)

	createFrame := callMCPToolSync(t, h, 4, "verify_tasks", map[string]any{
		"action":             "create",
		"audit_id":           startResp.AuditID,
		"title":              "Fix Run return value in app.go",
		"decision_id":        decResp.Decision.ID,
		"finding_ids":        []string{"F-001"},
		"affected_files":     []string{"app.go"},
		"verification_mode":  "server_command_and_review",
		"verify_command_ids": []string{"unit_fail"},
	})
	createResp, _ := parseTasksResp(t, createFrame.Raw)

	execFrame := callMCPToolSync(t, h, 5, "verify_tasks", map[string]any{
		"action":             "execute",
		"audit_id":           startResp.AuditID,
		"task_id":            createResp.Task.ID,
		"expected_revision":  createResp.Task.Revision,
		"verify_command_ids": []string{"unit_fail"},
		"edits": []map[string]any{{
			"path":    "app.go",
			"action":  "modify",
			"content": "package app\n\nfunc Run() string {\n\treturn \"fixed_v2\"\n}\n",
		}},
	})
	if execFrame.Raw["error"] != nil {
		t.Fatalf("expected MCP tool error result, not JSON-RPC error: %+v", execFrame.Raw)
	}
	resMap, ok := execFrame.Raw["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result map: %+v", execFrame.Raw)
	}
	if isErr, _ := resMap["isError"].(bool); !isErr {
		t.Fatalf("F-008 expected isError=true on failing staged execute, got %+v", resMap)
	}
	contentArr, _ := resMap["content"].([]any)
	if len(contentArr) < 2 {
		t.Fatalf("F-008 expected error text + structured TasksResponse diagnostics in MCP content, got %d block(s): %+v", len(contentArr), contentArr)
	}
	errBlock, _ := contentArr[0].(map[string]any)
	diagBlock, _ := contentArr[1].(map[string]any)
	errText, _ := errBlock["text"].(string)
	diagJSON, _ := diagBlock["text"].(string)
	if strings.TrimSpace(errText) == "" {
		t.Fatalf("F-008 expected non-empty error text in content[0], got %+v", errBlock)
	}
	for _, secret := range []string{"sk-proj-MCPStagedSecretToken1234567890ABCD", "SecretMCPBearer987654321"} {
		if strings.Contains(errText, secret) || strings.Contains(diagJSON, secret) {
			t.Fatalf("F-008 secret %q leaked in MCP error diagnostics:\nerrText=%s\ndiagJSON=%s", secret, errText, diagJSON)
		}
	}
	if !strings.Contains(diagJSON, sandbox.RedactionMarker) {
		t.Fatalf("F-008 expected redaction marker %q in structured diagnostics JSON:\n%s", sandbox.RedactionMarker, diagJSON)
	}

	var diagResp transport.TasksResponse
	if err := json.Unmarshal([]byte(diagJSON), &diagResp); err != nil {
		t.Fatalf("F-008 content[1] is not valid TasksResponse JSON: %v\nraw:\n%s", err, diagJSON)
	}
	if len(diagResp.CommandResults) != 1 || diagResp.CommandResults[0].CommandID != "unit_fail" || diagResp.CommandResults[0].ExitCode == 0 {
		t.Fatalf("F-008 expected structured command_results for unit_fail with non-zero exit code, got %+v", diagResp.CommandResults)
	}
	if strings.TrimSpace(diagResp.DiagnosisSummary) == "" {
		t.Fatalf("F-008 expected non-empty diagnosis_summary in structured diagnostics: %+v", diagResp)
	}
	if diagResp.ActiveExecution == nil || diagResp.ActiveExecution.Status != types.TaskExecFailed {
		t.Fatalf("F-008 expected ActiveExecution.Status=FAILED, got %+v", diagResp.ActiveExecution)
	}

	// Failed staged execution MUST NOT mutate live workspace.
	assertWorkspaceUntouched(t, ws, origApp)
}
