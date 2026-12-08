package mcp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func makeSyntheticGoRepo(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/synth\n\ngo 1.22\n",
		"README.md": `# Synth App

Synth App provides arithmetic calculations exposed through an HTTP handler.
`,
		"internal/core/calc.go": `package core

// Add returns the sum of a and b.
func Add(a, b int) int {
	return a + b
}

// Sub returns a minus b.
func Sub(a, b int) int {
	return a - b
}
`,
		"internal/core/calc_test.go": `package core

import "testing"

func TestAdd(t *testing.T) {
	if Add(2, 3) != 5 {
		t.Fatal("unexpected sum")
	}
}
`,
		"internal/api/handler.go": `package api

import "example.com/synth/internal/core"

// ComputeResponse is returned by Compute.
type ComputeResponse struct {
	Total int
}

// Compute adds x and y via core.Add.
func Compute(x, y int) ComputeResponse {
	return ComputeResponse{Total: core.Add(x, y)}
}
`,
		"cmd/app/main.go": `package main

import (
	"fmt"

	"example.com/synth/internal/api"
)

func main() {
	fmt.Println(api.Compute(1, 2).Total)
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return ws
}

func makeLazyMCPTestService(t *testing.T, magpieURL, sessionsDir string) *orchestrator.Service {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = magpieURL
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "antigravity/gemini-2.5-pro", APIFormat: "openai_chat"},
	}
	store := session.NewStoreLazy(sessionsDir)
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	return orchestrator.New(cfg, store, reg, pb)
}

func callMCPToolSync(t *testing.T, h *rawMCPHarness, id int, tool string, args any) rpcFrame {
	t.Helper()
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": args,
		},
	})
	wantID := strconv.Itoa(id)
	for {
		f, ok := h.readFrame(t)
		if !ok {
			t.Fatalf("unexpected EOF waiting for %s response id=%d", tool, id)
		}
		if method, _ := f.Raw["method"].(string); method == "notifications/progress" {
			continue
		}
		if f.RawID != wantID {
			t.Fatalf("expected response id=%s for %s, got frame=%+v", wantID, tool, f)
		}
		return f
	}
}

func parseProjectResp(t *testing.T, msg map[string]any) transport.ProjectResponse {
	t.Helper()
	if msg["error"] != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", msg["error"])
	}
	res, ok := msg["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result object: %+v", msg)
	}
	if isErr, _ := res["isError"].(bool); isErr {
		t.Fatalf("verify_project returned isError=true: %s", extractMCPText(t, msg))
	}
	txt := extractMCPText(t, msg)
	var out transport.ProjectResponse
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("unmarshal ProjectResponse: %v\nraw:\n%s", err, txt)
	}
	return out
}

func TestMCPVerifyProjectEndToEndStaticAndLazyStartup(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	var httpCalls atomic.Int32
	zeroHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		t.Errorf("unexpected external HTTP request during static verify_project flow: %s %s", r.Method, r.URL.Path)
		http.Error(w, "no external calls permitted", http.StatusInternalServerError)
	}))
	t.Cleanup(zeroHTTP.Close)

	ws := makeSyntheticGoRepo(t)
	sessionsDir := filepath.Join(t.TempDir(), "lazy_sessions_root")

	svc := makeLazyMCPTestService(t, zeroHTTP.URL+"/v1", sessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-project"))

	// Lazy startup MUST NOT create sessionsDir before any write action.
	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lazy sessionsDir %s not to exist after server construction, stat err=%v", sessionsDir, err)
	}

	// 1. initialize + tools/list MUST still create ZERO directories on disk.
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "2.0"},
		},
	})
	if initFrame, ok := h.readFrame(t); !ok || initFrame.RawID != "1" || initFrame.Raw["error"] != nil {
		t.Fatalf("initialize failed: ok=%v frame=%+v", ok, initFrame)
	}

	h.writeJSON(t, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	listFrame, ok := h.readFrame(t)
	if !ok || listFrame.RawID != "2" || listFrame.Raw["error"] != nil {
		t.Fatalf("tools/list failed: ok=%v frame=%+v", ok, listFrame)
	}
	rawTools, _ := listFrame.Raw["result"].(map[string]any)["tools"].([]any)
	if len(rawTools) != 11 {
		t.Fatalf("tools/list count = %d, want 11", len(rawTools))
	}
	if lastName, _ := rawTools[10].(map[string]any)["name"].(string); lastName != "verify_project" {
		t.Fatalf("tools/list[10].name = %q, want verify_project", lastName)
	}
	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("initialize + tools/list created sessionsDir %s unexpectedly, stat err=%v", sessionsDir, err)
	}

	// 2. sync -> builds knowledge graph lazily in sessionsDir with 0 HTTP calls.
	syncFrame := callMCPToolSync(t, h, 3, "verify_project", map[string]any{
		"action":         "sync",
		"workspace_path": ws,
		"verify_content": true,
	})
	syncResp := parseProjectResp(t, syncFrame.Raw)
	if syncResp.Action != transport.ProjectActionSync || syncResp.WorkspaceHash == "" {
		t.Fatalf("unexpected sync response: %+v", syncResp)
	}
	if syncResp.GraphSummary == nil || !syncResp.GraphSummary.Complete || syncResp.GraphSummary.FileCount < 5 {
		t.Fatalf("expected complete graph with >=5 files, got %+v", syncResp.GraphSummary)
	}

	// 3. query (blast_radius) on internal/core/calc.go.
	queryFrame := callMCPToolSync(t, h, 4, "verify_project", map[string]any{
		"action":         "query",
		"workspace_path": ws,
		"query_kind":     string(types.QueryBlastRadius),
		"target_paths":   []string{"internal/core/calc.go"},
		"max_depth":      3,
	})
	queryResp := parseProjectResp(t, queryFrame.Raw)
	if queryResp.Action != transport.ProjectActionQuery || queryResp.QueryResult == nil {
		t.Fatalf("unexpected query response: %+v", queryResp)
	}
	if queryResp.QueryResult.Kind != types.QueryBlastRadius {
		t.Fatalf("query kind = %q, want %q", queryResp.QueryResult.Kind, types.QueryBlastRadius)
	}
	if len(queryResp.QueryResult.Nodes) == 0 {
		t.Fatalf("expected non-empty blast_radius nodes, got %+v", queryResp.QueryResult)
	}

	// 4. understand -> static ($0) epistemically stratified synthesis.
	understandFrame := callMCPToolSync(t, h, 5, "verify_project", map[string]any{
		"action":         "understand",
		"workspace_path": ws,
	})
	understandResp := parseProjectResp(t, understandFrame.Raw)
	if understandResp.Action != transport.ProjectActionUnderstand || understandResp.Understanding == nil {
		t.Fatalf("unexpected understand response: %+v", understandResp)
	}
	if understandResp.Understanding.WorkspaceHash != syncResp.WorkspaceHash {
		t.Fatalf("understanding workspace_hash = %q, want %q", understandResp.Understanding.WorkspaceHash, syncResp.WorkspaceHash)
	}
	if len(understandResp.Understanding.Modules) < 2 {
		t.Fatalf("expected >=2 modules in ProjectUnderstanding, got %+v", understandResp.Understanding.Modules)
	}
	if understandResp.Understanding.TestingProfile.TotalTestFiles < 1 {
		t.Fatalf("expected >=1 test file in TestingProfile, got %+v", understandResp.Understanding.TestingProfile)
	}

	// 5. discover -> static ($0) multi-perspective opportunity & evolution-risk discovery.
	discoverFrame := callMCPToolSync(t, h, 6, "verify_project", map[string]any{
		"action":                  "discover",
		"workspace_path":          ws,
		"perspectives":            []string{"architecture", "reliability", "maintainability"},
		"include_evolution_risks": true,
		"max_opportunities":       15,
	})
	discoverResp := parseProjectResp(t, discoverFrame.Raw)
	if discoverResp.Action != transport.ProjectActionDiscover || discoverResp.WorkspaceHash != syncResp.WorkspaceHash {
		t.Fatalf("unexpected discover response: %+v", discoverResp)
	}
	if discoverResp.GraphSummary == nil {
		t.Fatalf("expected graph_summary in discover response, got %+v", discoverResp)
	}

	// 6. impact -> static ($0) 9-dimension system impact analysis.
	impactFrame := callMCPToolSync(t, h, 7, "verify_project", map[string]any{
		"action":          "impact",
		"workspace_path":  ws,
		"target_paths":    []string{"internal/core/calc.go"},
		"proposed_change": "Change Add signature to return (int64, error) for overflow protection",
		"max_depth":       3,
	})
	impactResp := parseProjectResp(t, impactFrame.Raw)
	if impactResp.Action != transport.ProjectActionImpact || impactResp.Impact == nil {
		t.Fatalf("unexpected impact response: %+v", impactResp)
	}
	if impactResp.Impact.WorkspaceHash != syncResp.WorkspaceHash {
		t.Fatalf("impact workspace_hash = %q, want %q", impactResp.Impact.WorkspaceHash, syncResp.WorkspaceHash)
	}
	dimensions := []types.ImpactDimensionDetail{
		impactResp.Impact.RelatedModules,
		impactResp.Impact.PublicInterfaces,
		impactResp.Impact.ExistingBehavior,
		impactResp.Impact.DataStructures,
		impactResp.Impact.Dependencies,
		impactResp.Impact.AffectedTests,
		impactResp.Impact.Performance,
		impactResp.Impact.UserExperience,
		impactResp.Impact.BackwardCompatibility,
	}
	for i, dim := range dimensions {
		if strings.TrimSpace(dim.Dimension) == "" || strings.TrimSpace(dim.Summary) == "" {
			t.Fatalf("impact dimension[%d] missing name or summary: %+v", i, dim)
		}
	}

	// 7. invalidate -> path-scoped then full invalidation preserving cost ledger.
	invPathFrame := callMCPToolSync(t, h, 8, "verify_project", map[string]any{
		"action":         "invalidate",
		"workspace_path": ws,
		"paths":          []string{"internal/core/calc.go"},
	})
	invPathResp := parseProjectResp(t, invPathFrame.Raw)
	if invPathResp.Action != transport.ProjectActionInvalidate || invPathResp.InvalidatedScope != "paths" || !invPathResp.CostLedgerPreserved {
		t.Fatalf("unexpected path invalidate response: %+v", invPathResp)
	}

	invFullFrame := callMCPToolSync(t, h, 9, "verify_project", map[string]any{
		"action":         "invalidate",
		"workspace_path": ws,
	})
	invFullResp := parseProjectResp(t, invFullFrame.Raw)
	if invFullResp.Action != transport.ProjectActionInvalidate || invFullResp.InvalidatedScope != "full" || !invFullResp.CostLedgerPreserved {
		t.Fatalf("unexpected full invalidate response: %+v", invFullResp)
	}

	if got := httpCalls.Load(); got != 0 {
		t.Fatalf("expected 0 external HTTP calls for static verify_project lifecycle, got %d", got)
	}
}

func TestMCPVerifyProjectValidationErrors(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	var httpCalls atomic.Int32
	zeroHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		http.Error(w, "no external calls permitted", http.StatusInternalServerError)
	}))
	t.Cleanup(zeroHTTP.Close)

	ws := makeSyntheticGoRepo(t)
	sessionsDir := filepath.Join(t.TempDir(), "lazy_err_sessions")

	svc := makeLazyMCPTestService(t, zeroHTTP.URL+"/v1", sessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-project"))

	cases := []struct {
		name   string
		args   any
		substr string
	}{
		{
			name:   "non_object_arguments",
			args:   "bad",
			substr: "invalid verify_project arguments",
		},
		{
			name:   "wrong_field_type",
			args:   map[string]any{"action": "sync", "workspace_path": ws, "max_files": "three"},
			substr: "invalid verify_project arguments",
		},
		{
			name:   "invalid_action",
			args:   map[string]any{"action": "bogus", "workspace_path": ws},
			substr: "unsupported project action",
		},
		{
			name:   "missing_workspace_path",
			args:   map[string]any{"action": "sync"},
			substr: "workspace_path is required",
		},
		{
			name:   "missing_query_kind",
			args:   map[string]any{"action": "query", "workspace_path": ws},
			substr: "query_kind",
		},
		{
			name:   "invalid_query_kind",
			args:   map[string]any{"action": "query", "workspace_path": ws, "query_kind": "not_a_query"},
			substr: "query_kind",
		},
		{
			name:   "use_model_on_sync",
			args:   map[string]any{"action": "sync", "workspace_path": ws, "use_model": true},
			substr: "strictly static",
		},
		{
			name:   "use_model_on_invalidate",
			args:   map[string]any{"action": "invalidate", "workspace_path": ws, "use_model": true},
			substr: "strictly static",
		},
		{
			name:   "use_model_on_query",
			args:   map[string]any{"action": "query", "workspace_path": ws, "query_kind": "blast_radius", "target_paths": []string{"cmd/app/main.go"}, "use_model": true},
			substr: "strictly static",
		},
	}

	for idx, tc := range cases {
		f := callMCPToolSync(t, h, idx+1, "verify_project", tc.args)
		assertMCPToolErrorContains(t, f.Raw, tc.name, tc.substr)
	}

	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("validation-rejected verify_project calls MUST NOT create sessionsDir %s, stat err=%v", sessionsDir, err)
	}
	if got := httpCalls.Load(); got != 0 {
		t.Fatalf("expected 0 external HTTP calls for validation error cases, got %d", got)
	}
}

func TestMCPVerifyProjectSessionsDirInsideWorkspaceFailsClosed(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/overlap\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	badRoot := filepath.Join(ws, ".forbidden_store")
	badSessionsDir := filepath.Join(badRoot, "sessions")

	svc := makeLazyMCPTestService(t, "http://127.0.0.1:1/v1", badSessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-project"))

	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "2.0"},
		},
	})
	if initFrame, ok := h.readFrame(t); !ok || initFrame.RawID != "1" || initFrame.Raw["error"] != nil {
		t.Fatalf("initialize failed: ok=%v frame=%+v", ok, initFrame)
	}

	h.writeJSON(t, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listFrame, ok := h.readFrame(t); !ok || listFrame.RawID != "2" || listFrame.Raw["error"] != nil {
		t.Fatalf("tools/list failed: ok=%v frame=%+v", ok, listFrame)
	}

	overlapCalls := []struct {
		name string
		tool string
		args map[string]any
	}{
		{name: "sync", tool: "verify_project", args: map[string]any{"action": "sync", "workspace_path": ws}},
		{name: "invalidate", tool: "verify_project", args: map[string]any{"action": "invalidate", "workspace_path": ws}},
		{name: "query", tool: "verify_project", args: map[string]any{"action": "query", "workspace_path": ws, "query_kind": "blast_radius", "target_paths": []string{"main.go"}}},
		{name: "understand", tool: "verify_project", args: map[string]any{"action": "understand", "workspace_path": ws}},
		{name: "discover", tool: "verify_project", args: map[string]any{"action": "discover", "workspace_path": ws}},
		{name: "impact", tool: "verify_project", args: map[string]any{"action": "impact", "workspace_path": ws, "target_paths": []string{"main.go"}}},
		{name: "verify_start_kg", tool: "verify_start", args: map[string]any{
			"workspace_path":      ws,
			"objective":           "Overlap guard on verify_start",
			"audit_type":          "design_or_plan",
			"artifact_text":       "design spec",
			"caller_family":       "google",
			"models":              []string{"claude-opus"},
			"use_knowledge_graph": true,
		}},
	}

	for i, tc := range overlapCalls {
		f := callMCPToolSync(t, h, i+10, tc.tool, tc.args)
		assertMCPToolErrorContains(t, f.Raw, tc.name, "cannot reside inside target workspace")
	}

	// Confirm ZERO files or directories were created inside workspace_path!
	if _, err := os.Stat(badRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlap-rejected calls created %s inside workspace, stat err=%v", badRoot, err)
	}
	entries, err := os.ReadDir(ws)
	if err != nil {
		t.Fatalf("readdir workspace: %v", err)
	}
	gotNames := make([]string, 0, len(entries))
	for _, e := range entries {
		gotNames = append(gotNames, e.Name())
	}
	wantNames := []string{"go.mod", "main.go"}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("workspace entries mutated on overlap rejection: got %v, want %v", gotNames, wantNames)
	}
}

func TestMCPVerifyStartAcceptsPhase2WorkflowFields(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
			})
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(rawBody), `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "wf_read_1",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":"internal/core/calc.go"}`,
							},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"architecture workflow verified","derived_invariants":[{"id":"INV-1","description":"pure math","source_ref":"internal/core/calc.go:1"}],"stage1_plan_checks":[{"requirement":"Review architecture","status":"IMPLEMENTED","evidence":"internal/core/calc.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	t.Cleanup(mock.Close)

	ws := makeSyntheticGoRepo(t)
	sessionsDir := filepath.Join(t.TempDir(), "workflow_sessions")

	svc := makeLazyMCPTestService(t, mock.URL+"/v1", sessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-project"))

	// Valid verify_start passing all 6 optional Phase 2 workflow fields.
	startFrame := callMCPToolSync(t, h, 1, "verify_start", map[string]any{
		"workspace_path":          ws,
		"objective":               "Review architecture of synth calculation module",
		"audit_type":              "design_or_plan",
		"artifact_text":           "Architecture overview for internal/core and internal/api.",
		"caller_family":           "google",
		"models":                  []string{"claude-opus"},
		"wait_seconds":            20,
		"task_type":               "ARCHITECTURE_REVIEW",
		"workflow_depth":          "deep",
		"include_discovery":       true,
		"include_impact_analysis": true,
		"autonomy_mode":           "advisory",
		"use_knowledge_graph":     true,
	})
	resp := parseAuditResp(t, startFrame.Raw)
	if resp.Status != types.JobCompleted || resp.Verdict != types.VerdictPass {
		t.Fatalf("expected completed PASS from verify_start with workflow fields, got status=%s verdict=%s (%+v)", resp.Status, resp.Verdict, resp)
	}
	if resp.WorkflowPlan == nil {
		t.Fatalf("expected non-nil workflow_plan on AuditResponse, got %+v", resp)
	}
	if resp.WorkflowPlan.TaskType != types.TaskArchitectureReview {
		t.Fatalf("workflow_plan.task_type = %q, want %q", resp.WorkflowPlan.TaskType, types.TaskArchitectureReview)
	}
	if resp.WorkflowPlan.Depth != types.WorkflowDepthDeep {
		t.Fatalf("workflow_plan.depth = %q, want %q", resp.WorkflowPlan.Depth, types.WorkflowDepthDeep)
	}
	if !resp.WorkflowPlan.EnableDiscovery {
		t.Fatalf("workflow_plan.enable_discovery = false, want true")
	}
	if !resp.WorkflowPlan.EnableImpactAnalysis {
		t.Fatalf("workflow_plan.enable_impact_analysis = false, want true")
	}
	if resp.WorkflowPlan.EffectiveAutonomyMode != "advisory" {
		t.Fatalf("workflow_plan.effective_autonomy_mode = %q, want advisory", resp.WorkflowPlan.EffectiveAutonomyMode)
	}
	if !resp.WorkflowPlan.UseKnowledgeGraph {
		t.Fatalf("workflow_plan.use_knowledge_graph = false, want true")
	}

	// Invalid Phase 2 workflow field values fail cleanly with MCP isError=true.
	invalidWorkflowCalls := []struct {
		name   string
		args   map[string]any
		substr string
	}{
		{
			name: "invalid_task_type",
			args: map[string]any{
				"workspace_path": ws,
				"objective":      "check invalid task_type",
				"task_type":      "BOGUS_TASK",
			},
			substr: "invalid task_type",
		},
		{
			name: "invalid_workflow_depth",
			args: map[string]any{
				"workspace_path": ws,
				"objective":      "check invalid workflow_depth",
				"workflow_depth": "ultra",
			},
			substr: "invalid workflow_depth",
		},
		{
			name: "invalid_autonomy_mode",
			args: map[string]any{
				"workspace_path": ws,
				"objective":      "check invalid autonomy_mode",
				"autonomy_mode":  "root",
			},
			substr: "autonomy",
		},
	}
	for i, tc := range invalidWorkflowCalls {
		f := callMCPToolSync(t, h, i+10, "verify_start", tc.args)
		assertMCPToolErrorContains(t, f.Raw, tc.name, tc.substr)
	}
}

func TestMCPVerifyProjectCompactDetailReducesPayload(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	var httpCalls atomic.Int32
	zeroHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		t.Errorf("unexpected HTTP request during static compact detail test: %s %s", r.Method, r.URL.Path)
		http.Error(w, "no external calls permitted", http.StatusInternalServerError)
	}))
	t.Cleanup(zeroHTTP.Close)

	ws := makeSyntheticGoRepo(t)
	sessionsDir := filepath.Join(t.TempDir(), "compact_detail_sessions")
	svc := makeLazyMCPTestService(t, zeroHTTP.URL+"/v1", sessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-project"))

	syncFrame := callMCPToolSync(t, h, 1, "verify_project", map[string]any{
		"action":         "sync",
		"workspace_path": ws,
		"verify_content": true,
	})
	_ = parseProjectResp(t, syncFrame.Raw)

	cases := []struct {
		name      string
		baseArgs  map[string]any
		verifyCmp func(t *testing.T, resp transport.ProjectResponse)
	}{
		{
			name: "understand",
			baseArgs: map[string]any{
				"action":         "understand",
				"workspace_path": ws,
			},
			verifyCmp: func(t *testing.T, resp transport.ProjectResponse) {
				t.Helper()
				if resp.Understanding == nil || len(resp.Understanding.Modules) < 2 {
					t.Fatalf("compact understand missing modules: %+v", resp.Understanding)
				}
				if resp.Understanding.TestingProfile.TotalTestFiles < 1 {
					t.Fatalf("compact understand missing testing_profile: %+v", resp.Understanding.TestingProfile)
				}
			},
		},
		{
			name: "discover",
			baseArgs: map[string]any{
				"action":                  "discover",
				"workspace_path":          ws,
				"perspectives":            []string{"architecture", "reliability", "maintainability"},
				"include_evolution_risks": true,
				"max_opportunities":       15,
			},
			verifyCmp: func(t *testing.T, resp transport.ProjectResponse) {
				t.Helper()
				if len(resp.Opportunities)+len(resp.EvolutionRisks) == 0 {
					t.Fatalf("compact discover unexpectedly dropped all items: %+v", resp)
				}
				for _, o := range resp.Opportunities {
					if o.ID == "" || o.Title == "" || len(o.EvidenceRefs) > 3 || len(o.RecommendedSolution) > 245 || o.ConsequenceIfUnresolved != "" {
						t.Fatalf("compact discover opportunity not projected cleanly: %+v", o)
					}
				}
			},
		},
		{
			name: "impact",
			baseArgs: map[string]any{
				"action":          "impact",
				"workspace_path":  ws,
				"target_paths":    []string{"internal/core/calc.go"},
				"proposed_change": "Change Add signature to return (int64, error) for overflow protection",
				"max_depth":       3,
			},
			verifyCmp: func(t *testing.T, resp transport.ProjectResponse) {
				t.Helper()
				if resp.Impact == nil || resp.Impact.RelatedModules.Dimension == "" || resp.Impact.BackwardCompatibility.Dimension == "" {
					t.Fatalf("compact impact missing core dimensions: %+v", resp.Impact)
				}
			},
		},
	}

	nextID := 10
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fullArgs := make(map[string]any, len(tc.baseArgs)+1)
			compactArgs := make(map[string]any, len(tc.baseArgs)+1)
			for k, v := range tc.baseArgs {
				fullArgs[k] = v
				compactArgs[k] = v
			}
			fullArgs["detail"] = "full"
			compactArgs["detail"] = "compact"

			fullFrame := callMCPToolSync(t, h, nextID, "verify_project", fullArgs)
			nextID++
			_ = parseProjectResp(t, fullFrame.Raw)
			fullText := extractMCPText(t, fullFrame.Raw)

			compactFrame := callMCPToolSync(t, h, nextID, "verify_project", compactArgs)
			nextID++
			compactResp := parseProjectResp(t, compactFrame.Raw)
			compactText := extractMCPText(t, compactFrame.Raw)

			tc.verifyCmp(t, compactResp)
			if len(compactText) >= len(fullText) {
				t.Fatalf("%s compact payload (%d bytes) must be strictly smaller than full (%d bytes)\ncompact:\n%s\nfull:\n%s",
					tc.name, len(compactText), len(fullText), compactText, fullText)
			}
		})
	}

	if got := httpCalls.Load(); got != 0 {
		t.Fatalf("expected 0 HTTP calls during compact detail test, got %d", got)
	}
}

func TestMCPVerifyProjectInvalidDenyGlobFailsClosed(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	var httpCalls atomic.Int32
	zeroHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		t.Errorf("unexpected HTTP request on invalid deny glob: %s %s", r.Method, r.URL.Path)
		http.Error(w, "no external calls permitted", http.StatusInternalServerError)
	}))
	t.Cleanup(zeroHTTP.Close)

	ws := makeSyntheticGoRepo(t)
	if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte("deny_globs:\n  - \"[unclosed\"\n"), 0o600); err != nil {
		t.Fatalf("write .crossverify.yaml: %v", err)
	}

	sessionsDir := filepath.Join(t.TempDir(), "invalid_glob_sessions")
	svc := makeLazyMCPTestService(t, zeroHTTP.URL+"/v1", sessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-project"))

	syncFrame := callMCPToolSync(t, h, 1, "verify_project", map[string]any{
		"action":         "sync",
		"workspace_path": ws,
	})
	assertMCPToolErrorContains(t, syncFrame.Raw, "sync_invalid_deny_glob", "deny_globs")

	understandFrame := callMCPToolSync(t, h, 2, "verify_project", map[string]any{
		"action":         "understand",
		"workspace_path": ws,
	})
	assertMCPToolErrorContains(t, understandFrame.Raw, "understand_invalid_deny_glob", "deny_globs")

	if got := httpCalls.Load(); got != 0 {
		t.Fatalf("expected 0 HTTP calls when deny glob is invalid, got %d", got)
	}
}
