package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
