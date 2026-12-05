package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func startTestServer(t *testing.T, svc *orchestrator.Service) (send func(map[string]any), recv func() map[string]any, shutdown func()) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	srv := NewServer(svc, "0.1.0-test")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, inR, outW)
	}()

	reader := bufio.NewReader(outR)
	send = func(msg map[string]any) {
		b, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal rpc: %v", err)
		}
		if _, err := inW.Write(append(b, '\n')); err != nil {
			t.Fatalf("write rpc: %v", err)
		}
	}
	recv = func() map[string]any {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read rpc: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal(line, &out); err != nil {
			t.Fatalf("unmarshal rpc %q: %v", string(line), err)
		}
		return out
	}
	shutdown = func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		<-done
	}
	return send, recv, shutdown
}

func makeMCPTestService(t *testing.T, magpieURL string) *orchestrator.Service {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = magpieURL
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "antigravity/gemini-2.5-pro", APIFormat: "openai_chat"},
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	return orchestrator.New(cfg, store, reg, pb)
}

func TestMCPInitializeToolsListAndProgressNotifications(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
			})
			return
		}
		reqBody, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(reqBody), `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id": "r1", "type": "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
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
					"content": `{"verdict":"PASS","summary":"clean","derived_invariants":[{"id":"INV-1","description":"tests pass","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify feature","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	defer mock.Close()

	svc := makeMCPTestService(t, mock.URL+"/v1")
	send, recv, shutdown := startTestServer(t, svc)
	defer shutdown()

	// 1. initialize capturing clientInfo.name="antigravity-desktop"
	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity-desktop", "version": "2.0"},
		},
	})
	initResp := recv()
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %+v", initResp)
	}

	// 2. tools/list -> preserves original 5 core tools in exact prefix order + registers all 6 additive tools (11 total)
	send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	listResp := recv()
	resMap := listResp["result"].(map[string]any)
	tools := resMap["tools"].([]any)
	wantPrefix := []string{"verify_start", "verify_status", "verify_reverify", "verify_cancel", "verify_models"}
	wantAll := []string{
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
	gotNames := make([]string, 0, len(tools))
	byToolName := map[string]map[string]any{}
	for _, rawT := range tools {
		tm, ok := rawT.(map[string]any)
		if !ok {
			t.Fatalf("tool entry not object: %T", rawT)
		}
		name, _ := tm["name"].(string)
		gotNames = append(gotNames, name)
		byToolName[name] = tm
	}
	if len(gotNames) < len(wantPrefix) || !slices.Equal(gotNames[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("tools/list prefix = %v, want prefix %v", gotNames, wantPrefix)
	}
	if !slices.Equal(gotNames, wantAll) {
		t.Fatalf("tools/list = %v, want exact 11-tool list %v", gotNames, wantAll)
	}
	if len(gotNames) != len(byToolName) {
		t.Fatalf("tools/list contains duplicate tool names: %v", gotNames)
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
		gotReq := toStringSlice(t, schema["required"], name+".required")
		if !slices.Equal(gotReq, wantReq) {
			t.Fatalf("%s.required = %v, want %v", name, gotReq, wantReq)
		}
	}

	// 3. verify_models detects host_family="google" from captured clientInfo
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "verify_models", "arguments": map[string]any{}},
	})
	modResp := recv()
	txt := extractMCPText(t, modResp)
	if !strings.Contains(txt, `"host_family": "google"`) {
		t.Fatalf("expected host_family=google in verify_models, got:\n%s", txt)
	}

	// 4. verify_start with _meta.progressToken emits notifications/progress then returns PASS
	wsStart := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsStart, "app.go"), []byte("package app\n"), 0o600)
	send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":  "verify_start",
			"_meta": map[string]any{"progressToken": "tok-1"},
			"arguments": map[string]any{
				"workspace_path":       wsStart,
				"objective":            "Verify feature",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
				"wait_seconds":         10,
			},
		},
	})
	sawProgress := false
	for {
		msg := recv()
		if method, ok := msg["method"].(string); ok && method == "notifications/progress" {
			sawProgress = true
			continue
		}
		if msg["id"] == float64(4) {
			body := extractMCPText(t, msg)
			if !strings.Contains(body, `"verdict": "PASS"`) {
				t.Fatalf("expected PASS in verify_start response, got:\n%s", body)
			}
			break
		}
	}
	if !sawProgress {
		t.Fatalf("expected at least one notifications/progress message")
	}
}

func TestMCPEndToEndDesignPlanAndCodeDeliveryOverStdio(t *testing.T) {
	var callNum atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := string(body)
		w.Header().Set("Content-Type", "application/json")

		if strings.Contains(s, "SLOW_CANCEL_TEST") {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Second):
			}
		}

		// Design/plan inline flow: round 1 FAIL on inline:sec-1, round 2 PASS after revised inline text
		if strings.Contains(s, "DESIGN_INLINE_FLOW") {
			if strings.Contains(s, "Adversarial Re-Verification Round") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"rollback covered","source_ref":"inline:sec-1"}],"stage1_plan_checks":[{"requirement":"Include rollback steps","status":"IMPLEMENTED","evidence":"inline:sec-1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"inline:sec-1","evidence":"updated draft","counterexample_or_impact":""}]}`,
					}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","derived_invariants":[{"id":"INV-1","description":"rollback required","source_ref":"inline:sec-1"}],"stage1_plan_checks":[{"requirement":"Include rollback steps","status":"MISSING","evidence":"inline:sec-1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"inline:sec-1","evidence":"missing rollback","counterexample_or_impact":"cannot recover"}]}`,
				}}},
			})
			return
		}

		// Code delivery flow: round 1 inspects main.go then requests host cmd -> NEEDS_HOST_EVIDENCE;
		// round 2 receives host_command_outputs -> PASS via grounded host-only continuation.
		n := callNum.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id":   "call_read_main",
						"type": "function",
						"function": map[string]any{
							"name":      "read_file",
							"arguments": `{"path":"main.go","start_line":1,"end_line":10}`,
						},
					}},
				}}},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"tests required","source_ref":"main.go:1"}],"stage1_plan_checks":[{"requirement":"Verify code","status":"IMPLEMENTED","evidence":"main.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":["go test ./..."]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"tests pass","source_ref":"main.go:1"}],"stage1_plan_checks":[{"requirement":"Verify code","status":"IMPLEMENTED","evidence":"main.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer mock.Close()

	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n"), 0o600)

	svc := makeMCPTestService(t, mock.URL+"/v1")
	send, recv, shutdown := startTestServer(t, svc)
	defer shutdown()

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_ = recv()

	// 1. Inline design_or_plan FAIL -> reverify with updated artifact_text -> PASS
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "DESIGN_INLINE_FLOW review",
				"audit_type":     "design_or_plan",
				"artifact_text":  "# Plan v1\nNo rollback",
				"wait_seconds":   10,
			},
		},
	})
	r1 := parseAuditResp(t, recv())
	if r1.Verdict != types.VerdictFail {
		t.Fatalf("inline design round 1: want FAIL, got %+v", r1)
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_reverify",
			"arguments": map[string]any{
				"audit_id":        r1.AuditID,
				"author_response": "Added rollback section",
				"artifact_text":   "# Plan v2\nIncludes rollback steps",
				"wait_seconds":    10,
			},
		},
	})
	r2 := parseAuditResp(t, recv())
	if r2.Verdict != types.VerdictPass {
		t.Fatalf("inline design round 2: want PASS, got %+v", r2)
	}

	// 2. code_delivery NEEDS_HOST_EVIDENCE -> reverify with host_command_outputs -> PASS
	send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "CODE_FLOW check",
				"audit_type":     "code_delivery",
				"wait_seconds":   10,
			},
		},
	})
	c1 := parseAuditResp(t, recv())
	if c1.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("code round 1: want NEEDS_HOST_EVIDENCE, got %+v", c1)
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_reverify",
			"arguments": map[string]any{
				"audit_id":        c1.AuditID,
				"author_response": "Tests passed",
				"host_command_outputs": []any{
					map[string]any{"command": "go test ./...", "exit_code": 0, "output": "ok"},
				},
				"wait_seconds": 10,
			},
		},
	})
	c2 := parseAuditResp(t, recv())
	if c2.Verdict != types.VerdictPass {
		t.Fatalf("code round 2: want PASS, got %+v", c2)
	}

	// 3. verify_cancel on slow job
	send(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "SLOW_CANCEL_TEST",
				"wait_seconds":   0,
			},
		},
	})
	s1 := parseAuditResp(t, recv())
	if s1.Status != types.JobRunning {
		t.Fatalf("slow start: want running, got %+v", s1)
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_cancel",
			"arguments": map[string]any{"audit_id": s1.AuditID},
		},
	})
	s2 := parseAuditResp(t, recv())
	if s2.Status != types.JobCancelled {
		t.Fatalf("cancel: want cancelled, got %+v", s2)
	}
}

func extractMCPText(t *testing.T, msg map[string]any) string {
	t.Helper()
	if msg["error"] != nil {
		t.Fatalf("unexpected RPC error: %+v", msg["error"])
	}
	res := msg["result"].(map[string]any)
	content := res["content"].([]any)
	first := content[0].(map[string]any)
	return first["text"].(string)
}

func parseAuditResp(t *testing.T, msg map[string]any) transport.AuditResponse {
	t.Helper()
	txt := extractMCPText(t, msg)
	var ar transport.AuditResponse
	if err := json.Unmarshal([]byte(txt), &ar); err != nil {
		t.Fatalf("unmarshal AuditResponse from %q: %v", txt, err)
	}
	return ar
}
