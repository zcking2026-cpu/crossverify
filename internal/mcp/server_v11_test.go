package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestV11MCPRejectsMissingHostExitCodeAndExposesOptionSelectionSchema(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mock.Close()

	svc := makeMCPTestService(t, mock.URL+"/v1")
	send, recv, shutdown := startTestServer(t, svc)
	defer shutdown()

	// 1. tools/list advertises option_selection, options, reasoning_effort, max_turns
	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	listResp := recv()
	rawList := listResp["result"].(map[string]any)
	tools := rawList["tools"].([]any)
	foundStart := false
	for _, rawT := range tools {
		tm := rawT.(map[string]any)
		if tm["name"] == "verify_start" {
			foundStart = true
			props := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
			for _, key := range []string{"options", "reasoning_effort", "max_turns"} {
				if _, ok := props[key]; !ok {
					t.Fatalf("verify_start schema missing %q", key)
				}
			}
		}
	}
	if !foundStart {
		t.Fatalf("verify_start missing from tools/list")
	}

	// 2. Missing exit_code in host_command_outputs must fail JSON argument decoding (never silently default to 0!).
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path":       t.TempDir(),
				"objective":            "Check missing exit_code",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "output": "ok"}},
			},
		},
	})
	resp := recv()
	resMap := resp["result"].(map[string]any)
	isErr, _ := resMap["isError"].(bool)
	txt := extractMCPText(t, resp)
	if !isErr || !strings.Contains(txt, "exit_code") {
		t.Fatalf("expected isError citing missing exit_code, got isError=%v text=%q", isErr, txt)
	}
}

func TestV11MCPVerifyStatusCompactAndFull(t *testing.T) {
	cfg := config.DefaultConfig()
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_compact_status_test"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: t.TempDir(),
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "One core issue found",
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Add retry loop", Status: "IMPLEMENTED", Evidence: "magpie.go:110"},
				{Requirement: "Emit compact status", Status: "PARTIAL", Evidence: "server.go:10"},
			},
			Findings: []types.Finding{
				{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:42", Summary: "nil deref on empty input", Evidence: "line 42", MinimalFix: "guard empty slice before indexing"},
				{ID: "F-002", Stage: 3, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "app.go:88", Summary: "minor log format"},
				{ID: "F-003", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "app.go:99", Summary: "already fixed"},
			},
		},
		Reviewers: map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("save session: %v", err)
	}

	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	svc := orchestrator.New(cfg, store, reg, pb)
	send, recv, shutdown := startTestServer(t, svc)
	defer shutdown()

	// 1. tools/list advertises `detail` on verify_status and `triage_only` on verify_reverify.
	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	listResp := recv()
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	foundDetail := false
	foundTriageOnly := false
	for _, rawT := range tools {
		tm := rawT.(map[string]any)
		if tm["name"] == "verify_status" {
			props := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
			if _, ok := props["detail"]; ok {
				foundDetail = true
			}
		}
		if tm["name"] == "verify_reverify" {
			props := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
			if _, ok := props["triage_only"]; ok {
				foundTriageOnly = true
			}
		}
	}
	if !foundDetail {
		t.Fatalf("verify_status schema missing `detail` property")
	}
	if !foundTriageOnly {
		t.Fatalf("verify_reverify schema missing `triage_only` property")
	}

	// 2. Default verify_status (no detail arg) returns compact summary and omits full report.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_status",
			"arguments": map[string]any{"audit_id": auditID},
		},
	})
	compactText := extractMCPText(t, recv())
	var compactResp transport.AuditResponse
	if err := json.Unmarshal([]byte(compactText), &compactResp); err != nil {
		t.Fatalf("unmarshal compact status: %v (%s)", err, compactText)
	}
	if compactResp.Report != nil || compactResp.MultiModelReport != nil {
		t.Fatalf("compact verify_status must omit full report, got Report=%+v Multi=%+v", compactResp.Report, compactResp.MultiModelReport)
	}
	if compactResp.CompactSummary == nil {
		t.Fatalf("compact verify_status missing CompactSummary")
	}
	if compactResp.CompactSummary.SeverityCounts["HIGH"] != 1 || compactResp.CompactSummary.SeverityCounts["MEDIUM"] != 1 || compactResp.CompactSummary.SeverityCounts["LOW"] != 0 {
		t.Fatalf("unexpected severity counts: %+v", compactResp.CompactSummary.SeverityCounts)
	}
	joinedBlockers := strings.Join(compactResp.CompactSummary.BlockingSummaries, "\n")
	if !strings.Contains(joinedBlockers, "F-001") || !strings.Contains(joinedBlockers, "minimal_fix: guard empty slice before indexing") || !strings.Contains(joinedBlockers, "Stage1:PARTIAL") {
		t.Fatalf("expected HIGH finding with minimal_fix and PARTIAL Stage1 item in blocking_summaries, got %v", compactResp.CompactSummary.BlockingSummaries)
	}
	if compactResp.SessionPath == "" {
		t.Fatalf("compact verify_status missing session_path")
	}
	if _, statErr := os.Stat(compactResp.SessionPath); statErr != nil {
		t.Fatalf("session_path %q does not exist: %v", compactResp.SessionPath, statErr)
	}

	// 3. Explicit detail="full" returns complete Report and omits CompactSummary.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_status",
			"arguments": map[string]any{"audit_id": auditID, "detail": "full"},
		},
	})
	fullText := extractMCPText(t, recv())
	var fullResp transport.AuditResponse
	if err := json.Unmarshal([]byte(fullText), &fullResp); err != nil {
		t.Fatalf("unmarshal full status: %v (%s)", err, fullText)
	}
	if fullResp.Report == nil || len(fullResp.Report.Findings) != 3 || fullResp.CompactSummary != nil {
		t.Fatalf("full verify_status should return full Report and nil CompactSummary, got report=%+v compact=%+v", fullResp.Report, fullResp.CompactSummary)
	}
}

func TestV11MCPCompactHostCmdsOptionEvalSchemaAndModelsEligibility(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{
				map[string]any{"id": "claude/claude-opus-4-6"},
				map[string]any{"id": "codex/gpt-5.4"},
			},
		})
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Seed NEEDS_HOST_EVIDENCE session and option_selection PASS session (F-010).
	_ = store.Save(&persistence.Session{
		AuditID:       "aud_needs_host_compact",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: t.TempDir(),
		LatestVerdict: types.VerdictNeedsHostEvidence,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictNeedsHostEvidence,
			Summary: "Need tests",
			Stage2CodeAndTests: types.Stage2Result{
				RequestedHostCommands: []string{"go test ./... -race"},
			},
		},
		Reviewers: map[string]*persistence.ReviewerState{},
	})
	_ = store.Save(&persistence.Session{
		AuditID:       "aud_opt_compact",
		Status:        types.JobCompleted,
		AuditType:     types.AuditOptionSelection,
		WorkspacePath: t.TempDir(),
		LatestVerdict: types.VerdictPass,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictPass,
			Summary: "Recommend option A",
			OptionEvaluation: &types.OptionEvaluation{
				RecommendedOption: "A",
				Rationale:         "Lower coupling",
				Options: []types.OptionAssessment{
					{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:1"}},
					{OptionID: "B", Feasibility: "RISKY", CodebaseEvidence: []string{"app.go:2"}},
				},
			},
		},
		Reviewers: map[string]*persistence.ReviewerState{},
	})

	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := orchestrator.New(cfg, store, reg, pb)
	send, recv, shutdown := startTestServer(t, svc)
	defer shutdown()

	// 1. F-011: tools/list exposes options.minItems=2 and items.required=["id"] (title optional).
	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	tools := recv()["result"].(map[string]any)["tools"].([]any)
	for _, rawT := range tools {
		tm := rawT.(map[string]any)
		if tm["name"] == "verify_start" || tm["name"] == "verify_reverify" {
			optSchema := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)["options"].(map[string]any)
			if minItems, _ := optSchema["minItems"].(float64); minItems != 2 {
				t.Fatalf("F-011: %s options.minItems = %v, want 2", tm["name"], optSchema["minItems"])
			}
			reqFields := optSchema["items"].(map[string]any)["required"].([]any)
			if len(reqFields) != 1 || reqFields[0] != "id" {
				t.Fatalf("F-011: %s options.items.required = %v, want [id]", tm["name"], reqFields)
			}
		}
	}

	// 2. F-010: compact status exposes requested_host_commands on NEEDS_HOST_EVIDENCE.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "verify_status", "arguments": map[string]any{"audit_id": "aud_needs_host_compact"}},
	})
	var respHost transport.AuditResponse
	if err := json.Unmarshal([]byte(extractMCPText(t, recv())), &respHost); err != nil {
		t.Fatalf("unmarshal compact host cmds: %v", err)
	}
	if respHost.CompactSummary == nil || len(respHost.CompactSummary.RequestedHostCommands) != 1 || respHost.CompactSummary.RequestedHostCommands[0] != "go test ./... -race" {
		t.Fatalf("F-010: compact verify_status missing requested_host_commands: %+v", respHost.CompactSummary)
	}

	// 3. F-010: compact status exposes option_evaluation on option_selection PASS.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "verify_status", "arguments": map[string]any{"audit_id": "aud_opt_compact"}},
	})
	var respOpt transport.AuditResponse
	if err := json.Unmarshal([]byte(extractMCPText(t, recv())), &respOpt); err != nil {
		t.Fatalf("unmarshal compact option_eval: %v", err)
	}
	if respOpt.CompactSummary == nil || respOpt.CompactSummary.OptionEvaluation == nil || respOpt.CompactSummary.OptionEvaluation.RecommendedOption != "A" {
		t.Fatalf("F-010: compact verify_status missing option_evaluation: %+v", respOpt.CompactSummary)
	}

	// 4. F-012: verify_models with empty host_family and allow_same_family=false MUST mark eligible=false!
	send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "verify_models", "arguments": map[string]any{}},
	})
	var respModels transport.ModelsResponse
	if err := json.Unmarshal([]byte(extractMCPText(t, recv())), &respModels); err != nil {
		t.Fatalf("unmarshal verify_models: %v", err)
	}
	if respModels.HostFamily != "" {
		t.Fatalf("expected empty HostFamily, got %q", respModels.HostFamily)
	}
	for _, m := range respModels.Models {
		if m.Eligible {
			t.Fatalf("F-012: model %s must NOT be marked eligible=true when host_family is empty and allow_same_family=false", m.Alias)
		}
	}
}
