package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/types"
)

type rawMCPHarness struct {
	inW    *io.PipeWriter
	outR   *io.PipeReader
	reader *bufio.Reader
	cancel context.CancelFunc
	done   chan struct{}
}

func startRawMCPHarness(t *testing.T, svc *Server) *rawMCPHarness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer outW.Close()
		_ = svc.Serve(ctx, inR, outW)
	}()
	h := &rawMCPHarness{
		inW:    inW,
		outR:   outR,
		reader: bufio.NewReaderSize(outR, 256*1024),
		cancel: cancel,
		done:   done,
	}
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		<-done
	})
	return h
}

func (h *rawMCPHarness) writeLineErr(line string) error {
	_, err := io.WriteString(h.inW, line+"\n")
	return err
}

func (h *rawMCPHarness) writeJSONErr(msg any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return h.writeLineErr(string(b))
}

func (h *rawMCPHarness) writeLine(t *testing.T, line string) {
	t.Helper()
	if err := h.writeLineErr(line); err != nil {
		t.Fatalf("write raw RPC line %q: %v", line, err)
	}
}

func (h *rawMCPHarness) writeJSON(t *testing.T, msg any) {
	t.Helper()
	if err := h.writeJSONErr(msg); err != nil {
		t.Fatalf("write RPC JSON: %v", err)
	}
}

func (h *rawMCPHarness) readFrame(t *testing.T) (map[string]any, bool) {
	t.Helper()
	for {
		line, err := h.reader.ReadBytes('\n')
		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			var out map[string]any
			if uerr := json.Unmarshal([]byte(trimmed), &out); uerr != nil {
				t.Fatalf("server emitted invalid JSON line %q: %v", trimmed, uerr)
			}
			return out, true
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, false
			}
			t.Fatalf("read server frame: %v", err)
		}
	}
}

func TestMCPProtocolErrorCodesAndNotifications(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	svc := makeMCPTestService(t, "http://127.0.0.1:1/v1")
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-contract"))

	// 1. Malformed JSON line -> -32700 parse error.
	h.writeLine(t, "{not valid json")
	f1, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected parse error response, got EOF")
	}
	err1, _ := f1["error"].(map[string]any)
	if err1 == nil || err1["code"] != float64(-32700) {
		t.Fatalf("expected -32700 parse error, got %+v", f1)
	}

	// 2. Unknown method -> -32601 method not found.
	h.writeLine(t, `{"jsonrpc":"2.0","id":2,"method":"unknown/method"}`)
	f2, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected method not found response, got EOF")
	}
	err2, _ := f2["error"].(map[string]any)
	if f2["id"] != float64(2) || err2 == nil || err2["code"] != float64(-32601) {
		t.Fatalf("expected id=2 and -32601 error, got %+v", f2)
	}

	// 3. Invalid tools/call params -> -32602 invalid params.
	h.writeLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":"bad"}`)
	f3, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected invalid params response, got EOF")
	}
	err3, _ := f3["error"].(map[string]any)
	if f3["id"] != float64(3) || err3 == nil || err3["code"] != float64(-32602) {
		t.Fatalf("expected id=3 and -32602 error, got %+v", f3)
	}

	// 4. Unknown tool -> id=4, result.isError=true, text contains "unknown tool".
	h.writeLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`)
	f4, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected unknown tool response, got EOF")
	}
	res4, _ := f4["result"].(map[string]any)
	isErr4, _ := res4["isError"].(bool)
	txt4 := extractMCPText(t, f4)
	if f4["id"] != float64(4) || f4["error"] != nil || !isErr4 || !strings.Contains(txt4, "unknown tool") {
		t.Fatalf("expected id=4 isError=true citing unknown tool, got %+v", f4)
	}

	// 5. initialize (id=5), notifications/initialized (no id), notifications/cancelled (no id),
	//    ping (id=6), and notification ping (no id) -> ONLY responses for id=5 and id=6!
	// Write concurrently so synchronous initialize/ping responses on unbuffered io.Pipe never block writes.
	writeErrCh := make(chan error, 1)
	go func() {
		defer close(writeErrCh)
		for _, fn := range []func() error{
			func() error {
				return h.writeJSONErr(map[string]any{
					"jsonrpc": "2.0",
					"id":      5,
					"method":  "initialize",
					"params": map[string]any{
						"protocolVersion": "2025-03-26",
						"clientInfo":      map[string]any{"name": "antigravity", "version": "1.0"},
					},
				})
			},
			func() error { return h.writeLineErr(`{"jsonrpc":"2.0","method":"notifications/initialized"}`) },
			func() error {
				return h.writeLineErr(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}`)
			},
			func() error { return h.writeLineErr(`{"jsonrpc":"2.0","id":6,"method":"ping"}`) },
			func() error { return h.writeLineErr(`{"jsonrpc":"2.0","method":"ping"}`) },
		} {
			if err := fn(); err != nil {
				writeErrCh <- err
				_ = h.inW.Close()
				return
			}
		}
		_ = h.inW.Close()
	}()

	var tail []map[string]any
	for {
		frame, ok := h.readFrame(t)
		if !ok {
			break
		}
		tail = append(tail, frame)
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("concurrent write error: %v", werr)
	}
	if len(tail) != 2 {
		t.Fatalf("expected exactly 2 responses (id=5 and id=6) and 0 responses for notifications, got %d: %+v", len(tail), tail)
	}

	f5 := tail[0]
	res5, _ := f5["result"].(map[string]any)
	srvInfo5, _ := res5["serverInfo"].(map[string]any)
	if f5["id"] != float64(5) || f5["error"] != nil || srvInfo5["name"] != "crossverify" || srvInfo5["version"] != "2.0.0-contract" {
		t.Fatalf("unexpected initialize response: %+v", f5)
	}

	f6 := tail[1]
	res6, _ := f6["result"].(map[string]any)
	if f6["id"] != float64(6) || f6["error"] != nil || res6 == nil || len(res6) != 0 {
		t.Fatalf("unexpected ping response: %+v", f6)
	}
}

func TestMCPConcurrentToolCallsAndPerTokenProgress(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	var turn1Arrivals atomic.Int32
	turn1Ready := make(chan struct{})
	var turn1Once sync.Once

	var turn2Arrivals atomic.Int32
	turn2Ready := make(chan struct{})
	var turn2Once sync.Once

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
			})
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		var reqPayload struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(rawBody, &reqPayload)

		hasToolResp := false
		for _, m := range reqPayload.Messages {
			if m.Role == "tool" {
				hasToolResp = true
				break
			}
		}

		if !hasToolResp {
			if turn1Arrivals.Add(1) >= 2 {
				turn1Once.Do(func() { close(turn1Ready) })
			}
			select {
			case <-turn1Ready:
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Second):
				http.Error(w, "turn 1 barrier timeout", http.StatusGatewayTimeout)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "call_read",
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

		if turn2Arrivals.Add(1) >= 2 {
			turn2Once.Do(func() { close(turn2Ready) })
		}
		select {
		case <-turn2Ready:
		case <-r.Context().Done():
			return
		case <-time.After(15 * time.Second):
			http.Error(w, "turn 2 barrier timeout", http.StatusGatewayTimeout)
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"concurrently verified","derived_invariants":[{"id":"INV-1","description":"passes","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Verify concurrent workspace","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	defer mock.Close()

	wsA := t.TempDir()
	wsB := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsA, "app.go"), []byte("package app\nfunc A() {}\n"), 0o600); err != nil {
		t.Fatalf("write wsA/app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsB, "app.go"), []byte("package app\nfunc B() {}\n"), 0o600); err != nil {
		t.Fatalf("write wsB/app.go: %v", err)
	}

	svc := makeMCPTestService(t, mock.URL+"/v1")
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-contract"))

	writeErrCh := make(chan error, 1)
	go func() {
		defer close(writeErrCh)
		reqs := []map[string]any{
			{
				"jsonrpc": "2.0",
				"id":      101,
				"method":  "tools/call",
				"params": map[string]any{
					"name": "verify_start",
					"_meta": map[string]any{
						"progressToken": "tok-A",
					},
					"arguments": map[string]any{
						"workspace_path": wsA,
						"objective":      "Verify concurrent workspace A",
						"caller_family":  "google",
						"host_command_outputs": []map[string]any{
							{"command": "go test ./...", "exit_code": 0, "output": "ok"},
						},
						"wait_seconds": 30,
					},
				},
			},
			{
				"jsonrpc": "2.0",
				"id":      102,
				"method":  "tools/call",
				"params": map[string]any{
					"name": "verify_start",
					"_meta": map[string]any{
						"progressToken": "tok-B",
					},
					"arguments": map[string]any{
						"workspace_path": wsB,
						"objective":      "Verify concurrent workspace B",
						"caller_family":  "google",
						"host_command_outputs": []map[string]any{
							{"command": "go test ./...", "exit_code": 0, "output": "ok"},
						},
						"wait_seconds": 30,
					},
				},
			},
		}
		for _, req := range reqs {
			if err := h.writeJSONErr(req); err != nil {
				writeErrCh <- err
				_ = h.inW.Close()
				return
			}
		}
		_ = h.inW.Close()
	}()

	respCounts := map[int]int{}
	progressCounts := map[string]int{}

	for {
		frame, ok := h.readFrame(t)
		if !ok {
			break
		}
		if method, _ := frame["method"].(string); method == "notifications/progress" {
			params, _ := frame["params"].(map[string]any)
			if params == nil {
				t.Fatalf("notifications/progress missing params: %+v", frame)
			}
			tok, _ := params["progressToken"].(string)
			msg, _ := params["message"].(string)
			if tok != "tok-A" && tok != "tok-B" {
				t.Fatalf("unexpected progressToken %q in %+v", tok, frame)
			}
			if strings.TrimSpace(msg) == "" {
				t.Fatalf("progress notification for %q has empty message: %+v", tok, frame)
			}
			progressCounts[tok]++
			continue
		}

		idFloat, hasID := frame["id"].(float64)
		if !hasID {
			t.Fatalf("unexpected non-notification frame without numeric id: %+v", frame)
		}
		id := int(idFloat)
		if id != 101 && id != 102 {
			t.Fatalf("unexpected response id %d: %+v", id, frame)
		}
		respCounts[id]++
		ar := parseAuditResp(t, frame)
		if ar.Status != types.JobCompleted || ar.Verdict != types.VerdictPass {
			t.Fatalf("id=%d expected completed PASS, got status=%s verdict=%s (%+v)", id, ar.Status, ar.Verdict, ar)
		}
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("concurrent write error: %v", werr)
	}

	if respCounts[101] != 1 || respCounts[102] != 1 {
		t.Fatalf("expected exactly 1 terminal response for 101 and 102, got %+v", respCounts)
	}
	if progressCounts["tok-A"] < 1 || progressCounts["tok-B"] < 1 {
		t.Fatalf("expected >=1 notifications/progress for both tok-A and tok-B, got %+v", progressCounts)
	}
	if turn1Arrivals.Load() != 2 || turn2Arrivals.Load() != 2 {
		t.Fatalf("expected both calls to overlap across 2 turns, got turn1=%d turn2=%d", turn1Arrivals.Load(), turn2Arrivals.Load())
	}
}

func structJSONFields(rt reflect.Type) []string {
	var fields []string
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		tag := f.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" {
			fields = append(fields, name)
		}
	}
	sort.Strings(fields)
	return fields
}

func mapKeysSorted(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func toStringSlice(t *testing.T, v any, label string) []string {
	t.Helper()
	if v == nil {
		return nil
	}
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("%s: expected array, got %T (%v)", label, v, v)
	}
	out := make([]string, 0, len(raw))
	for i, item := range raw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("%s[%d]: expected string, got %T (%v)", label, i, item, item)
		}
		out = append(out, s)
	}
	return out
}

func assertIntBounds(t *testing.T, prop map[string]any, wantMin, wantMax float64, label string) {
	t.Helper()
	if prop["type"] != "integer" {
		t.Fatalf("%s: type = %v, want integer", label, prop["type"])
	}
	if minVal, ok := prop["minimum"].(float64); !ok || minVal != wantMin {
		t.Fatalf("%s: minimum = %v, want %v", label, prop["minimum"], wantMin)
	}
	if maxVal, ok := prop["maximum"].(float64); !ok || maxVal != wantMax {
		t.Fatalf("%s: maximum = %v, want %v", label, prop["maximum"], wantMax)
	}
}

func assertOptionsAndHostCmdSchemas(t *testing.T, toolName string, props map[string]any) {
	t.Helper()

	optSchema, ok := props["options"].(map[string]any)
	if !ok {
		t.Fatalf("%s: missing options schema", toolName)
	}
	if optSchema["type"] != "array" {
		t.Fatalf("%s.options: type = %v, want array", toolName, optSchema["type"])
	}
	if minItems, ok := optSchema["minItems"].(float64); !ok || minItems != 2 {
		t.Fatalf("%s.options: minItems = %v, want 2", toolName, optSchema["minItems"])
	}
	optItems, _ := optSchema["items"].(map[string]any)
	if optItems == nil || optItems["type"] != "object" {
		t.Fatalf("%s.options.items invalid: %+v", toolName, optSchema["items"])
	}
	optReq := toStringSlice(t, optItems["required"], toolName+".options.items.required")
	if !slices.Equal(optReq, []string{"id"}) {
		t.Fatalf("%s.options.items.required = %v, want [id]", toolName, optReq)
	}
	optProps, _ := optItems["properties"].(map[string]any)
	wantOptKeys := structJSONFields(reflect.TypeOf(types.CandidateOption{}))
	if gotOptKeys := mapKeysSorted(optProps); !reflect.DeepEqual(gotOptKeys, wantOptKeys) {
		t.Fatalf("%s.options.items.properties = %v, want %v", toolName, gotOptKeys, wantOptKeys)
	}

	hostSchema, ok := props["host_command_outputs"].(map[string]any)
	if !ok {
		t.Fatalf("%s: missing host_command_outputs schema", toolName)
	}
	if hostSchema["type"] != "array" {
		t.Fatalf("%s.host_command_outputs: type = %v, want array", toolName, hostSchema["type"])
	}
	hostItems, _ := hostSchema["items"].(map[string]any)
	if hostItems == nil || hostItems["type"] != "object" {
		t.Fatalf("%s.host_command_outputs.items invalid: %+v", toolName, hostSchema["items"])
	}
	hostReq := toStringSlice(t, hostItems["required"], toolName+".host_command_outputs.items.required")
	if !slices.Equal(hostReq, []string{"command", "exit_code"}) {
		t.Fatalf("%s.host_command_outputs.items.required = %v, want [command exit_code]", toolName, hostReq)
	}
	hostProps, _ := hostItems["properties"].(map[string]any)
	wantHostKeys := structJSONFields(reflect.TypeOf(types.HostCommandOutput{}))
	if gotHostKeys := mapKeysSorted(hostProps); !reflect.DeepEqual(gotHostKeys, wantHostKeys) {
		t.Fatalf("%s.host_command_outputs.items.properties = %v, want %v", toolName, gotHostKeys, wantHostKeys)
	}
}

func TestMCPAllFiveToolSchemasMatchContract(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	svc := makeMCPTestService(t, "http://127.0.0.1:1/v1")
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-contract"))

	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	_ = h.inW.Close()

	resp, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected tools/list response, got EOF")
	}
	if resp["error"] != nil {
		t.Fatalf("tools/list returned error: %+v", resp["error"])
	}
	resMap, _ := resp["result"].(map[string]any)
	rawTools, _ := resMap["tools"].([]any)
	if len(rawTools) != 5 {
		t.Fatalf("expected exact count 5 tools, got %d", len(rawTools))
	}

	wantOrder := []string{"verify_start", "verify_status", "verify_reverify", "verify_cancel", "verify_models"}
	gotOrder := make([]string, 0, len(rawTools))
	byName := map[string]map[string]any{}
	for _, rt := range rawTools {
		tm, ok := rt.(map[string]any)
		if !ok {
			t.Fatalf("tool entry not object: %T", rt)
		}
		name, _ := tm["name"].(string)
		gotOrder = append(gotOrder, name)
		byName[name] = tm
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("tool names = %v, want %v", gotOrder, wantOrder)
	}

	type verifyStatusArg struct {
		AuditID     string `json:"audit_id"`
		WaitSeconds *int   `json:"wait_seconds,omitempty"`
		Detail      string `json:"detail,omitempty"`
	}
	type verifyCancelArg struct {
		AuditID string `json:"audit_id"`
	}
	type verifyModelsArg struct {
		CallerFamily string `json:"caller_family,omitempty"`
	}

	specs := []struct {
		name         string
		argType      reflect.Type
		wantRequired []string
	}{
		{name: "verify_start", argType: reflect.TypeOf(types.StartAuditRequest{}), wantRequired: []string{"workspace_path", "objective"}},
		{name: "verify_status", argType: reflect.TypeOf(verifyStatusArg{}), wantRequired: []string{"audit_id"}},
		{name: "verify_reverify", argType: reflect.TypeOf(types.ReverifyRequest{}), wantRequired: []string{"audit_id"}},
		{name: "verify_cancel", argType: reflect.TypeOf(verifyCancelArg{}), wantRequired: []string{"audit_id"}},
		{name: "verify_models", argType: reflect.TypeOf(verifyModelsArg{}), wantRequired: nil},
	}

	propsByTool := map[string]map[string]any{}
	for _, sp := range specs {
		tm := byName[sp.name]
		if desc, _ := tm["description"].(string); strings.TrimSpace(desc) == "" {
			t.Fatalf("%s: empty description", sp.name)
		}
		schema, _ := tm["inputSchema"].(map[string]any)
		if schema == nil || schema["type"] != "object" {
			t.Fatalf("%s: inputSchema missing or not object: %+v", sp.name, tm["inputSchema"])
		}
		gotReq := toStringSlice(t, schema["required"], sp.name+".required")
		if len(gotReq) != len(sp.wantRequired) || !slices.Equal(gotReq, sp.wantRequired) {
			t.Fatalf("%s.required = %v, want %v", sp.name, gotReq, sp.wantRequired)
		}
		props, _ := schema["properties"].(map[string]any)
		if props == nil {
			t.Fatalf("%s: inputSchema.properties is nil", sp.name)
		}
		wantFields := structJSONFields(sp.argType)
		gotFields := mapKeysSorted(props)
		if !reflect.DeepEqual(gotFields, wantFields) {
			t.Fatalf("%s property set mismatch:\n got:  %v\n want: %v", sp.name, gotFields, wantFields)
		}
		propsByTool[sp.name] = props
	}

	// Enum assertions.
	assertEnum := func(toolName, propName string, want []string) {
		t.Helper()
		prop, _ := propsByTool[toolName][propName].(map[string]any)
		if prop == nil {
			t.Fatalf("%s.%s missing", toolName, propName)
		}
		got := toStringSlice(t, prop["enum"], toolName+"."+propName+".enum")
		if !slices.Equal(got, want) {
			t.Fatalf("%s.%s.enum = %v, want %v", toolName, propName, got, want)
		}
	}
	assertEnum("verify_start", "audit_type", []string{"code_delivery", "design_or_plan", "general_artifact", "option_selection"})
	assertEnum("verify_start", "delivery_mode", []string{"pre_commit", "committed"})
	assertEnum("verify_start", "reasoning_effort", []string{"low", "medium", "high", "xhigh", "none"})
	assertEnum("verify_reverify", "reasoning_effort", []string{"low", "medium", "high", "xhigh", "none"})
	assertEnum("verify_status", "detail", []string{"compact", "full"})
	assertEnum("verify_reverify", "reverify_scope", []string{"failing_only", "all"})

	// Integer bounds assertions.
	for _, toolName := range []string{"verify_start", "verify_status", "verify_reverify"} {
		prop, _ := propsByTool[toolName]["wait_seconds"].(map[string]any)
		assertIntBounds(t, prop, 0, 50, toolName+".wait_seconds")
	}
	for _, toolName := range []string{"verify_start", "verify_reverify"} {
		prop, _ := propsByTool[toolName]["max_turns"].(map[string]any)
		assertIntBounds(t, prop, 0, 40, toolName+".max_turns")
	}

	// Nested options & host_command_outputs schemas on verify_start and verify_reverify.
	assertOptionsAndHostCmdSchemas(t, "verify_start", propsByTool["verify_start"])
	assertOptionsAndHostCmdSchemas(t, "verify_reverify", propsByTool["verify_reverify"])
}
