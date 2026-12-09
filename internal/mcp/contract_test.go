package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type rawMCPHarness struct {
	inW    *io.PipeWriter
	outR   *io.PipeReader
	reader *bufio.Reader
	cancel context.CancelFunc
	done   chan struct{}
}

type rpcFrame struct {
	Raw   map[string]any
	RawID string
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

func (h *rawMCPHarness) readFrame(t *testing.T) (rpcFrame, bool) {
	t.Helper()
	line, err := h.reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read server frame: %v", err)
	}
	if errors.Is(err, io.EOF) {
		if len(line) == 0 {
			return rpcFrame{}, false
		}
		t.Fatalf("server emitted unterminated trailing data before EOF: %q", string(line))
	}
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		t.Fatalf("server emitted unexpected blank line %q", string(line))
	}
	var out map[string]any
	if uerr := json.Unmarshal([]byte(trimmed), &out); uerr != nil {
		t.Fatalf("server emitted invalid JSON line %q: %v", trimmed, uerr)
	}
	var idProbe struct {
		ID json.RawMessage `json:"id"`
	}
	if uerr := json.Unmarshal([]byte(trimmed), &idProbe); uerr != nil {
		t.Fatalf("extract id from JSON line %q: %v", trimmed, uerr)
	}
	return rpcFrame{
		Raw:   out,
		RawID: string(bytes.TrimSpace(idProbe.ID)),
	}, true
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
	err1, _ := f1.Raw["error"].(map[string]any)
	if f1.RawID != "" || err1 == nil || err1["code"] != float64(-32700) {
		t.Fatalf("expected omitted id and -32700 parse error, got %+v", f1.Raw)
	}

	// 2. Unknown method -> -32601 method not found.
	h.writeLine(t, `{"jsonrpc":"2.0","id":2,"method":"unknown/method"}`)
	f2, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected method not found response, got EOF")
	}
	err2, _ := f2.Raw["error"].(map[string]any)
	if f2.RawID != "2" || err2 == nil || err2["code"] != float64(-32601) {
		t.Fatalf("expected id=2 and -32601 error, got %+v", f2.Raw)
	}

	// 3. Invalid tools/call params -> -32602 invalid params.
	h.writeLine(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":"bad"}`)
	f3, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected invalid params response, got EOF")
	}
	err3, _ := f3.Raw["error"].(map[string]any)
	if f3.RawID != "3" || err3 == nil || err3["code"] != float64(-32602) {
		t.Fatalf("expected id=3 and -32602 error, got %+v", f3.Raw)
	}

	// 4. Unknown tool -> id=4, result.isError=true, text contains "unknown tool".
	h.writeLine(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`)
	f4, ok := h.readFrame(t)
	if !ok {
		t.Fatalf("expected unknown tool response, got EOF")
	}
	res4, _ := f4.Raw["result"].(map[string]any)
	isErr4, _ := res4["isError"].(bool)
	txt4 := extractMCPText(t, f4.Raw)
	if f4.RawID != "4" || f4.Raw["error"] != nil || !isErr4 || !strings.Contains(txt4, "unknown tool") {
		t.Fatalf("expected id=4 isError=true citing unknown tool, got %+v", f4.Raw)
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

	var tail []rpcFrame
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
	res5, _ := f5.Raw["result"].(map[string]any)
	srvInfo5, _ := res5["serverInfo"].(map[string]any)
	if f5.RawID != "5" || f5.Raw["error"] != nil || srvInfo5["name"] != "crossverify" || srvInfo5["version"] != "2.0.0-contract" {
		t.Fatalf("unexpected initialize response: %+v", f5.Raw)
	}

	f6 := tail[1]
	res6, _ := f6.Raw["result"].(map[string]any)
	if f6.RawID != "6" || f6.Raw["error"] != nil || res6 == nil || len(res6) != 0 {
		t.Fatalf("unexpected ping response: %+v", f6.Raw)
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
	// Register mock.Close BEFORE startRawMCPHarness so LIFO cleanup cancels Serve ctx before closing mock HTTP server.
	t.Cleanup(mock.Close)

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

	respCounts := map[string]int{}
	progressCounts := map[string]int{}

	for {
		frame, ok := h.readFrame(t)
		if !ok {
			break
		}
		if method, _ := frame.Raw["method"].(string); method == "notifications/progress" {
			params, _ := frame.Raw["params"].(map[string]any)
			if params == nil {
				t.Fatalf("notifications/progress missing params: %+v", frame.Raw)
			}
			tok, _ := params["progressToken"].(string)
			msg, _ := params["message"].(string)
			if tok != "tok-A" && tok != "tok-B" {
				t.Fatalf("unexpected progressToken %q in %+v", tok, frame.Raw)
			}
			if strings.TrimSpace(msg) == "" {
				t.Fatalf("progress notification for %q has empty message: %+v", tok, frame.Raw)
			}
			progressCounts[tok]++
			continue
		}

		if frame.RawID != "101" && frame.RawID != "102" {
			t.Fatalf("unexpected non-notification frame id %q: %+v", frame.RawID, frame.Raw)
		}
		respCounts[frame.RawID]++
		ar := parseAuditResp(t, frame.Raw)
		if ar.Status != types.JobCompleted || ar.Verdict != types.VerdictPass {
			t.Fatalf("id=%s expected completed PASS, got status=%s verdict=%s (%+v)", frame.RawID, ar.Status, ar.Verdict, ar)
		}
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("concurrent write error: %v", werr)
	}

	if respCounts["101"] != 1 || respCounts["102"] != 1 {
		t.Fatalf("expected exactly 1 terminal response for raw IDs 101 and 102, got %+v", respCounts)
	}
	if progressCounts["tok-A"] < 1 || progressCounts["tok-B"] < 1 {
		t.Fatalf("expected >=1 notifications/progress for both tok-A and tok-B, got %+v", progressCounts)
	}
	if turn1Arrivals.Load() != 2 || turn2Arrivals.Load() != 2 {
		t.Fatalf("expected both calls to overlap across 2 turns, got turn1=%d turn2=%d", turn1Arrivals.Load(), turn2Arrivals.Load())
	}
}

type serverDecoderBinding struct {
	namedType string
	fields    []string
}

func extractServerDecoderBindings(t *testing.T) map[string]serverDecoderBinding {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", nil, 0)
	if err != nil {
		t.Fatalf("parse server.go AST: %v", err)
	}

	var handleToolCallBody *ast.BlockStmt
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "handleToolCall" || fn.Recv == nil || len(fn.Recv.List) == 0 {
			continue
		}
		star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		if ident, ok := star.X.(*ast.Ident); ok && ident.Name == "Server" {
			handleToolCallBody = fn.Body
			break
		}
	}
	if handleToolCallBody == nil {
		t.Fatalf("could not locate (*Server).handleToolCall in server.go")
	}

	bindings := map[string]serverDecoderBinding{}
	ast.Inspect(handleToolCallBody, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		sel, ok := sw.Tag.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Name" {
			return true
		}
		for _, stmt := range sw.Body.List {
			cc, ok := stmt.(*ast.CaseClause)
			if !ok || len(cc.List) == 0 {
				continue
			}
			for _, expr := range cc.List {
				lit, ok := expr.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				toolName, uerr := strconv.Unquote(lit.Value)
				if uerr != nil {
					continue
				}
				for _, bodyStmt := range cc.Body {
					declStmt, ok := bodyStmt.(*ast.DeclStmt)
					if !ok {
						continue
					}
					gen, ok := declStmt.Decl.(*ast.GenDecl)
					if !ok || gen.Tok != token.VAR {
						continue
					}
					for _, spec := range gen.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok || len(vs.Names) == 0 || vs.Names[0].Name != "arg" {
							continue
						}
						switch typ := vs.Type.(type) {
						case *ast.StructType:
							var fields []string
							for _, fl := range typ.Fields.List {
								if fl.Tag == nil {
									continue
								}
								rawTag, terr := strconv.Unquote(fl.Tag.Value)
								if terr != nil {
									t.Fatalf("unquote struct tag in %s: %v", toolName, terr)
								}
								jtag := reflect.StructTag(rawTag).Get("json")
								if jtag == "" || jtag == "-" {
									continue
								}
								name, _, _ := strings.Cut(jtag, ",")
								if name != "" && name != "-" {
									fields = append(fields, name)
								}
							}
							sort.Strings(fields)
							bindings[toolName] = serverDecoderBinding{fields: fields}
						case *ast.SelectorExpr:
							if pkgIdent, ok := typ.X.(*ast.Ident); ok {
								bindings[toolName] = serverDecoderBinding{
									namedType: pkgIdent.Name + "." + typ.Sel.Name,
								}
							}
						}
					}
				}
			}
		}
		return false
	})
	return bindings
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

func assertPropType(t *testing.T, props map[string]any, field, wantType, prefix string) map[string]any {
	t.Helper()
	prop, ok := props[field].(map[string]any)
	if !ok {
		t.Fatalf("%s.%s missing or not object: %+v", prefix, field, props[field])
	}
	if prop["type"] != wantType {
		t.Fatalf("%s.%s.type = %v, want %q", prefix, field, prop["type"], wantType)
	}
	return prop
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
	for _, field := range []string{"id", "title", "summary"} {
		assertPropType(t, optProps, field, "string", toolName+".options.items.properties")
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
	assertPropType(t, hostProps, "command", "string", toolName+".host_command_outputs.items.properties")
	assertPropType(t, hostProps, "exit_code", "integer", toolName+".host_command_outputs.items.properties")
	assertPropType(t, hostProps, "output", "string", toolName+".host_command_outputs.items.properties")
	argvProp := assertPropType(t, hostProps, "argv", "array", toolName+".host_command_outputs.items.properties")
	argvItems, _ := argvProp["items"].(map[string]any)
	if argvItems == nil || argvItems["type"] != "string" {
		t.Fatalf("%s.host_command_outputs.items.properties.argv.items = %+v, want {type: string}", toolName, argvProp["items"])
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
	if resp.RawID != "1" || resp.Raw["error"] != nil {
		t.Fatalf("tools/list returned error or mismatched id: %+v", resp.Raw)
	}
	resMap, _ := resp.Raw["result"].(map[string]any)
	rawTools, _ := resMap["tools"].([]any)
	wantCorePrefix := []string{"verify_start", "verify_status", "verify_reverify", "verify_cancel", "verify_models"}
	wantOrder := []string{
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
	if len(rawTools) != len(wantOrder) {
		t.Fatalf("expected exact count %d tools, got %d", len(wantOrder), len(rawTools))
	}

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
	if len(gotOrder) < len(wantCorePrefix) || !slices.Equal(gotOrder[:len(wantCorePrefix)], wantCorePrefix) {
		t.Fatalf("core tool prefix = %v, want prefix %v", gotOrder, wantCorePrefix)
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("tool names = %v, want %v", gotOrder, wantOrder)
	}

	decoderBindings := extractServerDecoderBindings(t)

	specs := []struct {
		name          string
		wantNamedType string
		reflectType   reflect.Type
		wantRequired  []string
	}{
		{name: "verify_start", wantNamedType: "transport.StartAuditRequest", reflectType: reflect.TypeOf(transport.StartAuditRequest{}), wantRequired: []string{"workspace_path", "objective"}},
		{name: "verify_status", wantNamedType: "transport.StatusRequest", reflectType: reflect.TypeOf(transport.StatusRequest{}), wantRequired: []string{"audit_id"}},
		{name: "verify_reverify", wantNamedType: "transport.ReverifyRequest", reflectType: reflect.TypeOf(transport.ReverifyRequest{}), wantRequired: []string{"audit_id"}},
		{name: "verify_cancel", wantNamedType: "transport.CancelRequest", reflectType: reflect.TypeOf(transport.CancelRequest{}), wantRequired: []string{"audit_id"}},
		{name: "verify_models", wantNamedType: "transport.ModelsRequest", reflectType: reflect.TypeOf(transport.ModelsRequest{}), wantRequired: nil},
		{name: "verify_baseline", wantNamedType: "transport.BaselineRequest", reflectType: reflect.TypeOf(transport.BaselineRequest{}), wantRequired: []string{"action"}},
		{name: "verify_findings", wantNamedType: "transport.FindingsRequest", reflectType: reflect.TypeOf(transport.FindingsRequest{}), wantRequired: []string{"action", "audit_id"}},
		{name: "verify_discuss", wantNamedType: "transport.DiscussRequest", reflectType: reflect.TypeOf(transport.DiscussRequest{}), wantRequired: []string{"action", "audit_id"}},
		{name: "verify_decide", wantNamedType: "transport.DecideRequest", reflectType: reflect.TypeOf(transport.DecideRequest{}), wantRequired: []string{"action", "audit_id"}},
		{name: "verify_tasks", wantNamedType: "transport.TasksRequest", reflectType: reflect.TypeOf(transport.TasksRequest{}), wantRequired: []string{"action", "audit_id"}},
		{name: "verify_project", wantNamedType: "transport.ProjectRequest", reflectType: reflect.TypeOf(transport.ProjectRequest{}), wantRequired: []string{"action", "workspace_path"}},
	}
	if len(decoderBindings) != len(specs) {
		t.Fatalf("server.go (*Server).handleToolCall decoder count = %d, want %d", len(decoderBindings), len(specs))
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

		binding, ok := decoderBindings[sp.name]
		if !ok {
			t.Fatalf("server.go (*Server).handleToolCall missing switch case for %q", sp.name)
		}
		var wantFields []string
		if sp.wantNamedType != "" {
			if binding.namedType != sp.wantNamedType {
				t.Fatalf("%s decoder type in server.go = %q, want %q", sp.name, binding.namedType, sp.wantNamedType)
			}
			wantFields = structJSONFields(sp.reflectType)
		} else {
			if len(binding.fields) == 0 {
				t.Fatalf("%s anonymous decoder struct in server.go yielded zero JSON fields", sp.name)
			}
			wantFields = binding.fields
		}

		gotFields := mapKeysSorted(props)
		if !reflect.DeepEqual(gotFields, wantFields) {
			t.Fatalf("%s property set mismatch against server.go decoder:\n got:  %v\n want: %v", sp.name, gotFields, wantFields)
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
	assertEnum("verify_start", "detail", []string{"compact", "full"})
	assertEnum("verify_reverify", "reasoning_effort", []string{"low", "medium", "high", "xhigh", "none"})
	assertEnum("verify_reverify", "detail", []string{"compact", "full"})
	assertEnum("verify_status", "detail", []string{"compact", "full"})
	assertEnum("verify_reverify", "reverify_scope", []string{"failing_only", "all"})

	// Phase 1 additive schema property type assertions.
	rolesProp := assertPropType(t, propsByTool["verify_start"], "roles", "array", "verify_start.properties")
	if rolesItems, _ := rolesProp["items"].(map[string]any); rolesItems == nil || rolesItems["type"] != "string" {
		t.Fatalf("verify_start.properties.roles.items = %+v, want {type: string}", rolesProp["items"])
	}
	assertPropType(t, propsByTool["verify_start"], "baseline_id", "string", "verify_start.properties")
	assertPropType(t, propsByTool["verify_start"], "cost_budget_usd", "number", "verify_start.properties")
	assertPropType(t, propsByTool["verify_start"], "idempotency_key", "string", "verify_start.properties")
	assertPropType(t, propsByTool["verify_reverify"], "cost_budget_usd", "number", "verify_reverify.properties")
	assertPropType(t, propsByTool["verify_reverify"], "idempotency_key", "string", "verify_reverify.properties")
	assertPropType(t, propsByTool["verify_cancel"], "attempt_id", "string", "verify_cancel.properties")
	assertPropType(t, propsByTool["verify_cancel"], "idempotency_key", "string", "verify_cancel.properties")
	assertPropType(t, propsByTool["verify_models"], "include_providers", "boolean", "verify_models.properties")
	assertPropType(t, propsByTool["verify_models"], "include_profiles", "boolean", "verify_models.properties")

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

	// Phase 2 additive verify_discuss enums, types, and nested proposal DTO parity.
	discussProps := propsByTool["verify_discuss"]
	assertEnum("verify_discuss", "action", []string{"start", "respond", "rebut", "history", "summarize", "park"})
	assertEnum("verify_discuss", "stance", []string{"CLAIM", "CHALLENGE", "DEFEND", "REVISE", "WITHDRAW", "PROPOSE", "COUNTER", "VERIFY", "SUMMARIZE", "PARK"})
	assertEnum("verify_discuss", "detail", []string{"compact", "full"})
	for _, field := range []string{"action", "audit_id", "thread_id", "topic", "message", "stance", "reason", "detail", "idempotency_key"} {
		assertPropType(t, discussProps, field, "string", "verify_discuss.properties")
	}
	for _, field := range []string{"finding_ids", "target_reviewers", "verify_commands"} {
		arrProp := assertPropType(t, discussProps, field, "array", "verify_discuss.properties")
		if arrItems, _ := arrProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
			t.Fatalf("verify_discuss.properties.%s.items = %+v, want {type: string}", field, arrProp["items"])
		}
	}
	propSchema := assertPropType(t, discussProps, "proposal", "object", "verify_discuss.properties")
	propFields, _ := propSchema["properties"].(map[string]any)
	wantProposalKeys := structJSONFields(reflect.TypeOf(transport.DiscussProposalInput{}))
	if gotProposalKeys := mapKeysSorted(propFields); !reflect.DeepEqual(gotProposalKeys, wantProposalKeys) {
		t.Fatalf("verify_discuss.proposal.properties = %v, want %v", gotProposalKeys, wantProposalKeys)
	}
	for _, field := range []string{"title", "summary", "approach", "tradeoffs", "risks", "effort_estimate"} {
		assertPropType(t, propFields, field, "string", "verify_discuss.proposal.properties")
	}
	affProp := assertPropType(t, propFields, "affected_files", "array", "verify_discuss.proposal.properties")
	if affItems, _ := affProp["items"].(map[string]any); affItems == nil || affItems["type"] != "string" {
		t.Fatalf("verify_discuss.proposal.properties.affected_files.items = %+v, want {type: string}", affProp["items"])
	}
	assertAlternativeEvalSchema := func(evalSchema map[string]any, prefix string) {
		t.Helper()
		evalFields, _ := evalSchema["properties"].(map[string]any)
		wantEvalKeys := structJSONFields(reflect.TypeOf(types.AlternativeEvaluation{}))
		if gotEvalKeys := mapKeysSorted(evalFields); !reflect.DeepEqual(gotEvalKeys, wantEvalKeys) {
			t.Fatalf("%s.properties = %v, want %v", prefix, gotEvalKeys, wantEvalKeys)
		}
		dimSchema := assertPropType(t, evalFields, "dimensions", "object", prefix+".properties")
		dimFields, _ := dimSchema["properties"].(map[string]any)
		wantDimKeys := structJSONFields(reflect.TypeOf(types.AlternativeDimensionScores{}))
		if gotDimKeys := mapKeysSorted(dimFields); !reflect.DeepEqual(gotDimKeys, wantDimKeys) {
			t.Fatalf("%s.dimensions.properties = %v, want %v", prefix, gotDimKeys, wantDimKeys)
		}
		for _, dimName := range []string{
			"functional_completeness", "user_experience", "complexity", "maintainability",
			"performance", "reliability", "compatibility", "extensibility",
			"implementation_cost", "long_term_operational_cost",
			"correctness", "simplicity", "operational_cost", "implementation_effort",
		} {
			dimProp := assertPropType(t, dimFields, dimName, "integer", prefix+".dimensions.properties")
			assertIntBounds(t, dimProp, 0, 5, prefix+".dimensions."+dimName)
		}
		for _, arrField := range []string{
			"supporting_evidence", "advantages", "disadvantages",
			"hidden_dependencies", "long_term_consequences", "unresolved_uncertainties",
		} {
			arrProp := assertPropType(t, evalFields, arrField, "array", prefix+".properties")
			if arrItems, _ := arrProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
				t.Fatalf("%s.%s.items = %+v, want {type: string}", prefix, arrField, arrProp["items"])
			}
		}
		assertPropType(t, evalFields, "confidence", "number", prefix+".properties")
	}
	discussEvalProp := assertPropType(t, propFields, "evaluation", "object", "verify_discuss.proposal.properties")
	assertAlternativeEvalSchema(discussEvalProp, "verify_discuss.proposal.evaluation")

	// Phase 4 additive verify_baseline enums, types, and bounds parity.
	baselineProps := propsByTool["verify_baseline"]
	assertEnum("verify_baseline", "action", []string{"create", "get", "compare"})
	assertEnum("verify_baseline", "detail", []string{"compact", "full"})
	for _, field := range []string{"action", "workspace_path", "audit_id", "baseline_id", "requirements_text", "requirements_path", "caller_family", "detail", "idempotency_key"} {
		assertPropType(t, baselineProps, field, "string", "verify_baseline.properties")
	}
	assertPropType(t, baselineProps, "allow_same_family", "boolean", "verify_baseline.properties")
	bslCostProp := assertPropType(t, baselineProps, "cost_budget_usd", "number", "verify_baseline.properties")
	if minVal, ok := bslCostProp["minimum"].(float64); !ok || minVal != 0 {
		t.Fatalf("verify_baseline.cost_budget_usd.minimum = %v, want 0", bslCostProp["minimum"])
	}
	bslModelsProp := assertPropType(t, baselineProps, "models", "array", "verify_baseline.properties")
	if arrItems, _ := bslModelsProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
		t.Fatalf("verify_baseline.properties.models.items = %+v, want {type: string}", bslModelsProp["items"])
	}

	// Phase 5 additive verify_findings enums and types parity.
	findingsProps := propsByTool["verify_findings"]
	assertEnum("verify_findings", "action", []string{"list", "get", "validate", "replay"})
	assertEnum("verify_findings", "detail", []string{"compact", "full"})
	for _, field := range []string{"action", "audit_id", "finding_id", "severity", "category", "requirement_class", "validation_state", "detail", "idempotency_key"} {
		assertPropType(t, findingsProps, field, "string", "verify_findings.properties")
	}
	for _, field := range []string{"finding_ids", "verify_commands"} {
		arrProp := assertPropType(t, findingsProps, field, "array", "verify_findings.properties")
		if arrItems, _ := arrProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
			t.Fatalf("verify_findings.properties.%s.items = %+v, want {type: string}", field, arrProp["items"])
		}
	}
	findingChecksProp := assertPropType(t, findingsProps, "finding_checks", "array", "verify_findings.properties")
	findingChecksItems, _ := findingChecksProp["items"].(map[string]any)
	if findingChecksItems == nil || findingChecksItems["type"] != "object" {
		t.Fatalf("verify_findings.properties.finding_checks.items = %+v, want {type: object}", findingChecksProp["items"])
	}
	findingChecksReq := toStringSlice(t, findingChecksItems["required"], "verify_findings.finding_checks.items.required")
	if !slices.Equal(findingChecksReq, []string{"finding_id"}) {
		t.Fatalf("verify_findings.finding_checks.items.required = %v, want [finding_id]", findingChecksReq)
	}
	findingCheckProps, _ := findingChecksItems["properties"].(map[string]any)
	wantFindingCheckKeys := structJSONFields(reflect.TypeOf(types.FindingValidationCheck{}))
	if gotFindingCheckKeys := mapKeysSorted(findingCheckProps); !reflect.DeepEqual(gotFindingCheckKeys, wantFindingCheckKeys) {
		t.Fatalf("verify_findings.finding_checks.items.properties = %v, want %v", gotFindingCheckKeys, wantFindingCheckKeys)
	}
	for _, field := range []string{"finding_id", "expected_substring", "forbidden_substring", "command_id", "expected_output"} {
		assertPropType(t, findingCheckProps, field, "string", "verify_findings.finding_checks.items.properties")
	}
	assertPropType(t, findingCheckProps, "expected_exit_code", "integer", "verify_findings.finding_checks.items.properties")
	assertPropType(t, findingCheckProps, "expect_nonzero_exit", "boolean", "verify_findings.finding_checks.items.properties")

	// Phase 3 additive verify_decide enums and types parity.
	decideProps := propsByTool["verify_decide"]
	assertEnum("verify_decide", "action", []string{"record", "list", "get"})
	assertEnum("verify_decide", "outcome", []string{"ACCEPT", "PARTIAL_ACCEPT", "REJECT", "DEFER", "NEEDS_MORE_EVIDENCE"})
	assertEnum("verify_decide", "detail", []string{"compact", "full"})
	for _, field := range []string{"action", "audit_id", "decision_id", "thread_id", "outcome", "rationale", "supersedes_decision_id", "author", "detail", "idempotency_key"} {
		assertPropType(t, decideProps, field, "string", "verify_decide.properties")
	}
	for _, field := range []string{"finding_ids", "proposal_ids", "accepted_risks", "accepted_recommendations", "rejected_alternatives"} {
		arrProp := assertPropType(t, decideProps, field, "array", "verify_decide.properties")
		if arrItems, _ := arrProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
			t.Fatalf("verify_decide.properties.%s.items = %+v, want {type: string}", field, arrProp["items"])
		}
	}
	accReasonsProp := assertPropType(t, decideProps, "accepted_recommendation_reasons", "object", "verify_decide.properties")
	if accAddl, _ := accReasonsProp["additionalProperties"].(map[string]any); accAddl == nil || accAddl["type"] != "string" {
		t.Fatalf("verify_decide.properties.accepted_recommendation_reasons.additionalProperties = %+v, want {type: string}", accReasonsProp["additionalProperties"])
	}
	rejReasonsProp := assertPropType(t, decideProps, "rejected_alternative_reasons", "object", "verify_decide.properties")
	if rejAddl, _ := rejReasonsProp["additionalProperties"].(map[string]any); rejAddl == nil || rejAddl["type"] != "string" {
		t.Fatalf("verify_decide.properties.rejected_alternative_reasons.additionalProperties = %+v, want {type: string}", rejReasonsProp["additionalProperties"])
	}
	decideEvalProp := assertPropType(t, decideProps, "evaluation", "object", "verify_decide.properties")
	assertAlternativeEvalSchema(decideEvalProp, "verify_decide.evaluation")

	// Phase 6 + Phase 4 task execution additive verify_tasks enums, types, and bounds parity.
	tasksProps := propsByTool["verify_tasks"]
	assertEnum("verify_tasks", "action", []string{"create", "list", "get", "update", "verify", "plan", "execute", "pause", "resume", "cancel", "rollback"})
	assertEnum("verify_tasks", "verification_mode", []string{"server_command_and_review", "independent_review_only"})
	assertEnum("verify_tasks", "status", []string{"OPEN", "IN_PROGRESS", "IMPLEMENTED", "RE_REVIEW_PENDING", "VERIFIED", "REGRESSED", "DEFERRED"})
	assertEnum("verify_tasks", "detail", []string{"compact", "full"})
	assertEnum("verify_tasks", "autonomy_mode", []string{"advisory", "collaborative", "autonomous"})
	for _, field := range []string{"action", "audit_id", "task_id", "title", "description", "decision_id", "objective_grant_id", "verification_mode", "status", "reason", "re_review_audit_id", "detail", "idempotency_key", "attempt_id", "autonomy_mode"} {
		assertPropType(t, tasksProps, field, "string", "verify_tasks.properties")
	}
	assertPropType(t, tasksProps, "reconcile", "boolean", "verify_tasks.properties")
	expectedRevProp := assertPropType(t, tasksProps, "expected_revision", "integer", "verify_tasks.properties")
	if minVal, ok := expectedRevProp["minimum"].(float64); !ok || minVal != 1 {
		t.Fatalf("verify_tasks.expected_revision.minimum = %v, want 1", expectedRevProp["minimum"])
	}
	for _, field := range []string{"re_review_round", "max_diagnosis_iterations"} {
		intProp := assertPropType(t, tasksProps, field, "integer", "verify_tasks.properties")
		if minVal, ok := intProp["minimum"].(float64); !ok || minVal != 0 {
			t.Fatalf("verify_tasks.%s.minimum = %v, want 0", field, intProp["minimum"])
		}
	}
	for _, field := range []string{"finding_ids", "depends_on_task_ids", "affected_files", "accepted_solution_keys", "verify_command_ids"} {
		arrProp := assertPropType(t, tasksProps, field, "array", "verify_tasks.properties")
		if arrItems, _ := arrProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
			t.Fatalf("verify_tasks.properties.%s.items = %+v, want {type: string}", field, arrProp["items"])
		}
	}
	accSolProp, _ := tasksProps["accepted_solution_keys"].(map[string]any)
	accSolDesc, _ := accSolProp["description"].(string)
	for _, want := range []string{"creation-only", "action='create'", "decision_id", "ignored on action='update'"} {
		if !strings.Contains(accSolDesc, want) {
			t.Fatalf("verify_tasks.accepted_solution_keys.description missing %q: %q", want, accSolDesc)
		}
	}
	editsProp := assertPropType(t, tasksProps, "edits", "array", "verify_tasks.properties")
	editsItems, _ := editsProp["items"].(map[string]any)
	if editsItems == nil || editsItems["type"] != "object" {
		t.Fatalf("verify_tasks.properties.edits.items = %+v, want {type: object}", editsProp["items"])
	}
	editsReq := toStringSlice(t, editsItems["required"], "verify_tasks.edits.items.required")
	if !slices.Equal(editsReq, []string{"path", "action"}) {
		t.Fatalf("verify_tasks.edits.items.required = %v, want [path action]", editsReq)
	}
	editsItemProps, _ := editsItems["properties"].(map[string]any)
	wantEditKeys := structJSONFields(reflect.TypeOf(types.FileEditOp{}))
	if gotEditKeys := mapKeysSorted(editsItemProps); !reflect.DeepEqual(gotEditKeys, wantEditKeys) {
		t.Fatalf("verify_tasks.edits.items.properties = %v, want %v", gotEditKeys, wantEditKeys)
	}
	for _, field := range []string{"path", "action", "content", "expected_base_sha256"} {
		assertPropType(t, editsItemProps, field, "string", "verify_tasks.edits.items.properties")
	}
	editActionProp, _ := editsItemProps["action"].(map[string]any)
	gotEditActions := toStringSlice(t, editActionProp["enum"], "verify_tasks.edits.items.properties.action.enum")
	if !slices.Equal(gotEditActions, []string{"create", "modify", "delete"}) {
		t.Fatalf("verify_tasks.edits.items.properties.action.enum = %v, want [create modify delete]", gotEditActions)
	}

	// Phase 2 workflow properties on verify_start.
	wantTaskTypes := make([]string, 0, len(types.AllTaskTypes()))
	for _, tt := range types.AllTaskTypes() {
		wantTaskTypes = append(wantTaskTypes, string(tt))
	}
	wantDepths := make([]string, 0, len(types.AllWorkflowDepths()))
	for _, d := range types.AllWorkflowDepths() {
		wantDepths = append(wantDepths, string(d))
	}
	assertEnum("verify_start", "task_type", wantTaskTypes)
	assertEnum("verify_start", "workflow_depth", wantDepths)
	assertEnum("verify_start", "autonomy_mode", []string{"advisory", "collaborative", "autonomous"})
	for _, field := range []string{"task_type", "workflow_depth", "autonomy_mode"} {
		assertPropType(t, propsByTool["verify_start"], field, "string", "verify_start.properties")
	}
	for _, field := range []string{"include_discovery", "include_impact_analysis", "use_knowledge_graph"} {
		assertPropType(t, propsByTool["verify_start"], field, "boolean", "verify_start.properties")
	}

	// Phase 2 + Phase 7 + Phase 10 additive verify_project enums, types, and bounds parity.
	projectProps := propsByTool["verify_project"]
	assertEnum("verify_project", "action", []string{"sync", "invalidate", "query", "understand", "discover", "impact", "improve", "review", "workflow_status"})
	assertPropType(t, propsByTool["verify_decide"], "proposal_dispositions", "object", "verify_decide.properties")
	assertPropType(t, propsByTool["verify_decide"], "evaluation", "object", "verify_decide.properties")
	wantQueryKinds := make([]string, 0, len(types.AllGraphQueryKinds()))
	for _, qk := range types.AllGraphQueryKinds() {
		wantQueryKinds = append(wantQueryKinds, string(qk))
	}
	assertEnum("verify_project", "query_kind", wantQueryKinds)
	assertEnum("verify_project", "detail", []string{"compact", "full"})
	for _, field := range []string{"action", "workspace_path", "query_kind", "target", "proposed_change", "detail"} {
		assertPropType(t, projectProps, field, "string", "verify_project.properties")
	}
	for _, field := range []string{"verify_content", "force_full", "include_evolution_risks", "auto_sync", "use_model", "deep_mode", "disable_model", "adaptive_reasoning"} {
		assertPropType(t, projectProps, field, "boolean", "verify_project.properties")
	}
	for _, field := range []string{"max_files", "max_opportunities", "max_depth"} {
		intProp := assertPropType(t, projectProps, field, "integer", "verify_project.properties")
		if minVal, ok := intProp["minimum"].(float64); !ok || minVal != 0 {
			t.Fatalf("verify_project.%s.minimum = %v, want 0", field, intProp["minimum"])
		}
	}
	projCostProp := assertPropType(t, projectProps, "cost_budget_usd", "number", "verify_project.properties")
	if minVal, ok := projCostProp["minimum"].(float64); !ok || minVal != 0 {
		t.Fatalf("verify_project.cost_budget_usd.minimum = %v, want 0", projCostProp["minimum"])
	}
	for _, field := range []string{"paths", "target_paths", "focus_paths", "perspectives", "models"} {
		arrProp := assertPropType(t, projectProps, field, "array", "verify_project.properties")
		if arrItems, _ := arrProp["items"].(map[string]any); arrItems == nil || arrItems["type"] != "string" {
			t.Fatalf("verify_project.properties.%s.items = %+v, want {type: string}", field, arrProp["items"])
		}
	}

	// Batch 1 F-003 & Batch 3 F-004: verify_project tool and parameter descriptions accurately document
	// operator-controlled defaults, zero-call opt-outs (including adaptive_reasoning=false precedence),
	// atomic per-request vs durable workspace budgets, and compact business_workflows bounds.
	assertDescContains := func(label, desc string, wants []string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(desc, want) {
				t.Fatalf("%s missing %q: %q", label, want, desc)
			}
		}
	}
	projectDesc, _ := byName["verify_project"]["description"].(string)
	assertDescContains("verify_project.description", projectDesc, []string{
		"defaults.adaptive_project_reasoning=true",
		"$0.25",
		"defaults.project_reasoning_budget_usd",
		"read-only",
		"disable_model=true",
		"use_model=false",
		"adaptive_reasoning=false",
		"precedence over use_model=true",
		"disabled_by_caller",
		"cost_budget_usd",
		"atomically",
		"deep_mode=true",
	})
	tasksDesc, _ := byName["verify_tasks"]["description"].(string)
	assertDescContains("verify_tasks.description", tasksDesc, []string{
		"CodeModified",
		"TestsPassed/TestsStatus",
		"IndependentReviewPassed",
		"workflow_coordination",
		"ready_task_ids",
		"blocked_tasks",
		"re_review_plan_text",
		"pause/resume/cancel",
		"allow_writes=false",
	})
	for propName, wants := range map[string][]string{
		"action": {
			"sync/invalidate/query are strictly static-only",
			"review and workflow_status are strictly observational",
			"deep_mode/use_model",
		},
		"deep_mode": {
			"Deep Improvement Mode",
			"action='improve'",
			"$0 static read-only",
		},
		"adaptive_reasoning": {
			"defaults.adaptive_project_reasoning",
			"$0.25",
			"defaults.project_reasoning_budget_usd",
			"read-only",
			"use_model=true",
			"disabled_by_caller",
			"strictly static-only sync/invalidate/query",
		},
		"use_model": {
			"use_model=false",
			"adaptive_reasoning=false",
			"precedence over use_model=true",
			"disabled_by_caller",
			"strictly static-only sync/invalidate/query",
		},
		"disable_model": {
			"$0 static-only",
			"disabled_by_caller",
			"defaults.adaptive_project_reasoning=true",
			"deep_mode=true",
		},
		"max_model_calls": {
			"strictly static-only sync/invalidate/query",
		},
		"cost_budget_usd": {
			"durable workspace",
			"defaults.project_reasoning_budget_usd",
			"atomically",
		},
		"detail": {
			"business_workflows",
			"<=10 entities",
			"<=15 global transitions",
			"<=8 workflows",
			"<=6 steps",
			"<=6 local transitions",
			"<=10 gaps",
			"detail='full'",
		},
	} {
		prop, _ := projectProps[propName].(map[string]any)
		desc, _ := prop["description"].(string)
		assertDescContains("verify_project.properties."+propName+".description", desc, wants)
	}
}

func TestMCPVerifyModelsRejectsMalformedArguments(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
		})
	}))
	t.Cleanup(mock.Close)

	svc := makeMCPTestService(t, mock.URL+"/v1")
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-contract"))

	writeErrCh := make(chan error, 1)
	go func() {
		defer close(writeErrCh)
		rawCalls := []string{
			// 1. Omitted arguments -> must succeed.
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_models"}}`,
			// 2. Empty object {} -> must succeed.
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_models","arguments":{}}}`,
			// 3. Valid caller_family -> must succeed.
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"verify_models","arguments":{"caller_family":"google"}}}`,
			// 4. Wrong-typed / explicit-null arguments (string, array, number, null, wrong field type, null caller_family) -> MUST return isError=true!
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_models","arguments":"bad"}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"verify_models","arguments":[1,2]}}`,
			`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"verify_models","arguments":123}}`,
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"verify_models","arguments":{"caller_family":42}}}`,
			`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"verify_models","arguments":null}}`,
			`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"verify_models","arguments":{"caller_family":null}}}`,
			`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"verify_models","arguments":{"Caller_Family":null}}}`,
		}
		for _, line := range rawCalls {
			if err := h.writeLineErr(line); err != nil {
				writeErrCh <- err
				_ = h.inW.Close()
				return
			}
		}
		_ = h.inW.Close()
	}()

	byID := map[string]rpcFrame{}
	for {
		frame, ok := h.readFrame(t)
		if !ok {
			break
		}
		byID[frame.RawID] = frame
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("write error: %v", werr)
	}
	if len(byID) != 10 {
		t.Fatalf("expected 10 responses, got %d", len(byID))
	}

	for _, okID := range []string{"1", "2", "3"} {
		res, _ := byID[okID].Raw["result"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		if byID[okID].Raw["error"] != nil || isErr {
			t.Fatalf("id=%s valid verify_models call failed: %+v", okID, byID[okID].Raw)
		}
		txt := extractMCPText(t, byID[okID].Raw)
		var mr transport.ModelsResponse
		if err := json.Unmarshal([]byte(txt), &mr); err != nil {
			t.Fatalf("id=%s invalid ModelsResponse JSON: %v\n%s", okID, err, txt)
		}
	}

	for _, badID := range []string{"4", "5", "6", "7", "8", "9", "10"} {
		res, _ := byID[badID].Raw["result"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		txt := extractMCPText(t, byID[badID].Raw)
		if byID[badID].Raw["error"] != nil || !isErr || !strings.Contains(txt, "invalid verify_models arguments") {
			t.Fatalf("id=%s malformed verify_models arguments MUST return isError=true citing invalid verify_models arguments, got %+v", badID, byID[badID].Raw)
		}
	}
}

func assertMCPToolErrorContains(t *testing.T, msg map[string]any, label, substr string) {
	t.Helper()
	if msg["error"] != nil {
		t.Fatalf("%s: expected JSON-RPC tool result with isError=true, got top-level RPC error: %+v", label, msg["error"])
	}
	res, ok := msg["result"].(map[string]any)
	if !ok {
		t.Fatalf("%s: missing result object: %+v", label, msg)
	}
	isErr, _ := res["isError"].(bool)
	if !isErr {
		t.Fatalf("%s: expected result.isError=true, got %+v", label, res)
	}
	txt := extractMCPText(t, msg)
	if strings.TrimSpace(txt) == "" {
		t.Fatalf("%s: expected non-empty error text, got %+v", label, res)
	}
	if substr != "" && !strings.Contains(strings.ToLower(txt), strings.ToLower(substr)) {
		t.Fatalf("%s: error text %q missing expected substring %q", label, txt, substr)
	}
}

func assertObjectKeysWithinStruct(t *testing.T, label string, m map[string]any, rt reflect.Type, required []string, forbidden []string) {
	t.Helper()
	allowed := map[string]bool{}
	for _, f := range structJSONFields(rt) {
		allowed[f] = true
	}
	for k := range m {
		if !allowed[k] {
			t.Fatalf("%s: unexpected JSON key %q (allowed=%v)", label, k, structJSONFields(rt))
		}
	}
	for _, req := range required {
		if _, ok := m[req]; !ok {
			t.Fatalf("%s: missing required JSON key %q (got keys=%v)", label, req, mapKeysSorted(m))
		}
	}
	for _, forb := range forbidden {
		if _, ok := m[forb]; ok {
			t.Fatalf("%s: forbidden JSON key %q present (got keys=%v)", label, forb, mapKeysSorted(m))
		}
	}
}

func TestMCPToolErrorShapeMatrixAndHappyTriageAndIdempotentCancel(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	slowStarted := make(chan struct{})
	var slowStartedOnce sync.Once
	releaseSlow := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-releaseSlow:
		default:
			close(releaseSlow)
		}
	})

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{
					map[string]any{"id": "claude/claude-opus-4-6"},
					map[string]any{"id": "codex/gpt-5.4"},
					map[string]any{"id": "antigravity/gemini-2.5-pro"},
				},
			})
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		s := string(rawBody)

		if strings.Contains(s, "SLOW_RUNNING_CONFLICT") {
			slowStartedOnce.Do(func() { close(slowStarted) })
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Second):
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"slow done","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Slow test","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
			return
		}

		if strings.Contains(s, "TRIAGE_FLOW") {
			if strings.Contains(s, "Implemented agreed nil check") {
				if !strings.Contains(s, "func Safe(x *int)") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"choices": []any{map[string]any{"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":       "triage_read_3",
								"type":     "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
							}},
						}}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","summary":"F-001 fixed","derived_invariants":[{"id":"INV-1","description":"guard nil","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Check triage flow","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"app.go:1","evidence":"app.go:1","counterexample_or_impact":""}]}`,
					}}},
				})
				return
			}
			if strings.Contains(s, "Triage & Plan-Alignment Round") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"FAIL","summary":"aligned on F-001 minimal fix","derived_invariants":[{"id":"INV-1","description":"guard nil","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Check triage flow","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"guard nil","evidence":"app.go:1","counterexample_or_impact":"panic","minimal_fix":"add nil check"}]}`,
					}}},
				})
				return
			}
			if !strings.Contains(s, `"role":"tool"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "triage_read_1",
							"type":     "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
						}},
					}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","summary":"found F-001","derived_invariants":[{"id":"INV-1","description":"guard nil","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Check triage flow","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"app.go:1","summary":"guard nil","evidence":"app.go:1","counterexample_or_impact":"panic","minimal_fix":"add nil check"}]}`,
				}}},
			})
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"ok","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	t.Cleanup(mock.Close)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Safe() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	svc := makeMCPTestService(t, mock.URL+"/v1")
	send, recv, shutdown := startTestServer(t, svc)
	t.Cleanup(shutdown)

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "1.0"},
		},
	})
	_ = recv()

	// Seed a FAIL audit via verify_start to test triage_only happy-path, formal reverify -> PASS,
	// idempotent verify_cancel on completed audit, and verify_status/verify_reverify errors.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path":       ws,
				"objective":            "TRIAGE_FLOW verify app.go",
				"audit_type":           "code_delivery",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
				"wait_seconds":         20,
			},
		},
	})
	failResp := parseAuditResp(t, recv())
	if failResp.Verdict != types.VerdictFail || failResp.Round != 1 || failResp.SubstantiveRound != 1 {
		t.Fatalf("expected round 1 FAIL, got %+v", failResp)
	}

	// Happy-path triage_only=true reverify: increments Round=2, preserves SubstantiveRound=1, sets TriageOnly=true.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_reverify",
			"arguments": map[string]any{
				"audit_id":        failResp.AuditID,
				"author_response": "Align on minimal fix for F-001 before editing",
				"triage_only":     true,
				"wait_seconds":    20,
			},
		},
	})
	triageResp := parseAuditResp(t, recv())
	if triageResp.Status != types.JobCompleted || !triageResp.TriageOnly || triageResp.Verdict == types.VerdictPass ||
		triageResp.Round != 2 || triageResp.SubstantiveRound != 1 {
		t.Fatalf("triage_only reverify mismatch: got %+v", triageResp)
	}

	// Formal reverify (triage_only=false) converges to PASS (Round=3, SubstantiveRound=2).
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Safe(x *int) { if x == nil { return } }\n"), 0o600); err != nil {
		t.Fatalf("update app.go for formal reverify: %v", err)
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_reverify",
			"arguments": map[string]any{
				"audit_id":             failResp.AuditID,
				"author_response":      "Implemented agreed nil check for F-001",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
				"wait_seconds":         20,
			},
		},
	})
	passResp := parseAuditResp(t, recv())
	if passResp.Status != types.JobCompleted || passResp.TriageOnly || passResp.Verdict != types.VerdictPass ||
		passResp.Round != 3 || passResp.SubstantiveRound != 2 {
		t.Fatalf("formal reverify after triage expected completed PASS Round=3/Subst=2, got %+v", passResp)
	}

	// Idempotent verify_cancel on already-completed audit must return completed PASS (not cancelled / not error).
	send(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_cancel",
			"arguments": map[string]any{"audit_id": failResp.AuditID},
		},
	})
	cancelCompletedResp := recv()
	if res, _ := cancelCompletedResp["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Fatalf("idempotent verify_cancel on completed audit must not return isError: %+v", cancelCompletedResp)
	}
	parsedCancel := parseAuditResp(t, cancelCompletedResp)
	if parsedCancel.Status != types.JobCompleted || parsedCancel.Verdict != types.VerdictPass {
		t.Fatalf("idempotent verify_cancel on completed audit altered status/verdict: %+v", parsedCancel)
	}

	// Per-tool error-shape matrix across all 5 tools.
	errorCases := []struct {
		name    string
		tool    string
		rawArgs any
		substr  string
	}{
		// verify_start
		{name: "verify_start_malformed_type", tool: "verify_start", rawArgs: "bad", substr: "invalid verify_start arguments"},
		{name: "verify_start_malformed_field", tool: "verify_start", rawArgs: map[string]any{"workspace_path": 123}, substr: "invalid verify_start arguments"},
		{name: "verify_start_missing_workspace", tool: "verify_start", rawArgs: map[string]any{"objective": "check"}, substr: "workspace_path is required"},
		{name: "verify_start_missing_objective", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws}, substr: "objective is required"},
		{name: "verify_start_invalid_audit_type", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws, "objective": "check", "audit_type": "bogus"}, substr: "invalid audit_type"},
		{name: "verify_start_invalid_delivery_mode", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws, "objective": "check", "audit_type": "code_delivery", "delivery_mode": "bogus"}, substr: "invalid delivery_mode"},
		{name: "verify_start_max_turns_low", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws, "objective": "check", "max_turns": 3}, substr: "invalid max_turns"},
		{name: "verify_start_max_turns_high", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws, "objective": "check", "max_turns": 41}, substr: "invalid max_turns"},
		{name: "verify_start_max_turns_neg", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws, "objective": "check", "max_turns": -1}, substr: "invalid max_turns"},
		{name: "verify_start_missing_exit_code", tool: "verify_start", rawArgs: map[string]any{"workspace_path": ws, "objective": "check", "host_command_outputs": []map[string]any{{"command": "go test ./...", "output": "ok"}}}, substr: "exit_code"},
		// verify_status
		{name: "verify_status_malformed_type", tool: "verify_status", rawArgs: "bad", substr: "invalid verify_status arguments"},
		{name: "verify_status_malformed_field", tool: "verify_status", rawArgs: map[string]any{"audit_id": 123}, substr: "invalid verify_status arguments"},
		{name: "verify_status_missing_audit_id", tool: "verify_status", rawArgs: map[string]any{}, substr: "audit_id is required"},
		{name: "verify_status_unknown_audit_id", tool: "verify_status", rawArgs: map[string]any{"audit_id": "aud_unknown_status"}, substr: "aud_unknown_status"},
		{name: "verify_status_invalid_detail", tool: "verify_status", rawArgs: map[string]any{"audit_id": failResp.AuditID, "detail": "verbose"}, substr: "invalid detail"},
		// verify_reverify
		{name: "verify_reverify_malformed_type", tool: "verify_reverify", rawArgs: "bad", substr: "invalid verify_reverify arguments"},
		{name: "verify_reverify_malformed_field", tool: "verify_reverify", rawArgs: map[string]any{"audit_id": 123}, substr: "invalid verify_reverify arguments"},
		{name: "verify_reverify_missing_audit_id", tool: "verify_reverify", rawArgs: map[string]any{"author_response": "x"}, substr: "audit_id is required"},
		{name: "verify_reverify_unknown_audit_id", tool: "verify_reverify", rawArgs: map[string]any{"audit_id": "aud_unknown_reverify", "author_response": "x"}, substr: "aud_unknown_reverify"},
		{name: "verify_reverify_missing_exit_code", tool: "verify_reverify", rawArgs: map[string]any{"audit_id": failResp.AuditID, "host_command_outputs": []map[string]any{{"command": "go test ./...", "output": "ok"}}}, substr: "exit_code"},
		// verify_cancel
		{name: "verify_cancel_malformed_type", tool: "verify_cancel", rawArgs: "bad", substr: "invalid verify_cancel arguments"},
		{name: "verify_cancel_malformed_field", tool: "verify_cancel", rawArgs: map[string]any{"audit_id": 123}, substr: "invalid verify_cancel arguments"},
		{name: "verify_cancel_missing_audit_id", tool: "verify_cancel", rawArgs: map[string]any{}, substr: "audit_id is required"},
		{name: "verify_cancel_unknown_audit_id", tool: "verify_cancel", rawArgs: map[string]any{"audit_id": "aud_unknown_cancel"}, substr: "aud_unknown_cancel"},
		// verify_models
		{name: "verify_models_malformed_type", tool: "verify_models", rawArgs: "bad", substr: "invalid verify_models arguments"},
		// verify_baseline
		{name: "verify_baseline_malformed_type", tool: "verify_baseline", rawArgs: "bad", substr: "invalid verify_baseline arguments"},
		{name: "verify_baseline_malformed_field", tool: "verify_baseline", rawArgs: map[string]any{"cost_budget_usd": "nope"}, substr: "invalid verify_baseline arguments"},
		{name: "verify_baseline_missing_action", tool: "verify_baseline", rawArgs: map[string]any{"workspace_path": ws}, substr: "action is required"},
		{name: "verify_baseline_invalid_action", tool: "verify_baseline", rawArgs: map[string]any{"action": "bogus", "workspace_path": ws}, substr: "unsupported verify_baseline action"},
		{name: "verify_baseline_unknown_audit_id", tool: "verify_baseline", rawArgs: map[string]any{"action": "get", "audit_id": "aud_unknown_baseline"}, substr: "aud_unknown_baseline"},
		// verify_findings
		{name: "verify_findings_malformed_type", tool: "verify_findings", rawArgs: "bad", substr: "invalid verify_findings arguments"},
		{name: "verify_findings_malformed_field", tool: "verify_findings", rawArgs: map[string]any{"audit_id": 123}, substr: "invalid verify_findings arguments"},
		{name: "verify_findings_missing_audit_id", tool: "verify_findings", rawArgs: map[string]any{"action": "list"}, substr: "audit_id is required"},
		{name: "verify_findings_invalid_action", tool: "verify_findings", rawArgs: map[string]any{"action": "bogus", "audit_id": failResp.AuditID}, substr: "unsupported verify_findings action"},
		{name: "verify_findings_unknown_audit_id", tool: "verify_findings", rawArgs: map[string]any{"action": "list", "audit_id": "aud_unknown_findings"}, substr: "aud_unknown_findings"},
		// verify_discuss
		{name: "verify_discuss_malformed_type", tool: "verify_discuss", rawArgs: "bad", substr: "invalid verify_discuss arguments"},
		{name: "verify_discuss_malformed_field", tool: "verify_discuss", rawArgs: map[string]any{"audit_id": 123}, substr: "invalid verify_discuss arguments"},
		{name: "verify_discuss_missing_audit_id", tool: "verify_discuss", rawArgs: map[string]any{"action": "history"}, substr: "audit_id is required"},
		{name: "verify_discuss_invalid_action", tool: "verify_discuss", rawArgs: map[string]any{"action": "bogus", "audit_id": failResp.AuditID}, substr: "invalid discuss action"},
		{name: "verify_discuss_unknown_audit_id", tool: "verify_discuss", rawArgs: map[string]any{"action": "history", "audit_id": "aud_unknown_discuss"}, substr: "aud_unknown_discuss"},
		// verify_decide
		{name: "verify_decide_malformed_type", tool: "verify_decide", rawArgs: "bad", substr: "invalid verify_decide arguments"},
		{name: "verify_decide_malformed_field", tool: "verify_decide", rawArgs: map[string]any{"audit_id": 123}, substr: "invalid verify_decide arguments"},
		{name: "verify_decide_missing_audit_id", tool: "verify_decide", rawArgs: map[string]any{"action": "list"}, substr: "audit_id is required"},
		{name: "verify_decide_invalid_action", tool: "verify_decide", rawArgs: map[string]any{"action": "bogus", "audit_id": failResp.AuditID}, substr: "unsupported verify_decide action"},
		{name: "verify_decide_unknown_audit_id", tool: "verify_decide", rawArgs: map[string]any{"action": "list", "audit_id": "aud_unknown_decide"}, substr: "aud_unknown_decide"},
		// verify_tasks
		{name: "verify_tasks_malformed_type", tool: "verify_tasks", rawArgs: "bad", substr: "invalid verify_tasks arguments"},
		{name: "verify_tasks_malformed_field", tool: "verify_tasks", rawArgs: map[string]any{"expected_revision": "nope"}, substr: "invalid verify_tasks arguments"},
		{name: "verify_tasks_missing_audit_id", tool: "verify_tasks", rawArgs: map[string]any{"action": "list"}, substr: "audit_id is required"},
		{name: "verify_tasks_invalid_action", tool: "verify_tasks", rawArgs: map[string]any{"action": "bogus", "audit_id": failResp.AuditID}, substr: "unsupported verify_tasks action"},
		{name: "verify_tasks_unknown_audit_id", tool: "verify_tasks", rawArgs: map[string]any{"action": "list", "audit_id": "aud_unknown_tasks"}, substr: "aud_unknown_tasks"},
	}

	nextID := 10
	for _, tc := range errorCases {
		nextID++
		send(map[string]any{
			"jsonrpc": "2.0",
			"id":      nextID,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      tc.tool,
				"arguments": tc.rawArgs,
			},
		})
		assertMCPToolErrorContains(t, recv(), tc.name, tc.substr)
	}
	if sessDir := filepath.Dir(failResp.SessionPath); sessDir != "" {
		for _, missingID := range []string{
			"aud_unknown_cancel",
			"aud_unknown_status",
			"aud_unknown_reverify",
			"aud_unknown_baseline",
			"aud_unknown_findings",
			"aud_unknown_discuss",
			"aud_unknown_decide",
			"aud_unknown_tasks",
		} {
			for _, ext := range []string{".lock", ".json", ".cancel"} {
				p := filepath.Join(sessDir, missingID+ext)
				if _, statErr := os.Stat(p); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("unknown audit %s created orphan file %s (stat err=%v)", missingID, p, statErr)
				}
			}
		}
	}

	// Running-audit conflict on verify_reverify.
	nextID++
	send(map[string]any{
		"jsonrpc": "2.0", "id": nextID, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "SLOW_RUNNING_CONFLICT",
				"wait_seconds":   0,
			},
		},
	})
	runningResp := parseAuditResp(t, recv())
	if runningResp.Status != types.JobRunning {
		t.Fatalf("expected running status for slow audit, got %+v", runningResp)
	}
	select {
	case <-slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatalf("slow audit never reached mock Magpie server")
	}

	nextID++
	send(map[string]any{
		"jsonrpc": "2.0", "id": nextID, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_reverify",
			"arguments": map[string]any{
				"audit_id":        runningResp.AuditID,
				"author_response": "conflict check",
				"wait_seconds":    0,
			},
		},
	})
	assertMCPToolErrorContains(t, recv(), "verify_reverify_running_conflict", "currently running")

	close(releaseSlow)
	nextID++
	send(map[string]any{
		"jsonrpc": "2.0", "id": nextID, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_status",
			"arguments": map[string]any{"audit_id": runningResp.AuditID, "wait_seconds": 15},
		},
	})
	if st := parseAuditResp(t, recv()); st.Status != types.JobCompleted {
		t.Fatalf("expected released slow audit to complete, got %+v", st)
	}

	// verify_models with caller_family override overrides clientInfo ("google" -> "anthropic").
	nextID++
	send(map[string]any{
		"jsonrpc": "2.0", "id": nextID, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_models",
			"arguments": map[string]any{"caller_family": "anthropic"},
		},
	})
	modTxt := extractMCPText(t, recv())
	var modResp transport.ModelsResponse
	if err := json.Unmarshal([]byte(modTxt), &modResp); err != nil {
		t.Fatalf("unmarshal verify_models caller_family override: %v (%s)", err, modTxt)
	}
	if modResp.HostFamily != "anthropic" || !modResp.MagpieReachable || modResp.MagpieError != "" {
		t.Fatalf("unexpected verify_models response with caller_family=anthropic: %+v", modResp)
	}
	byAlias := map[string]transport.ModelStatusInfo{}
	for _, m := range modResp.Models {
		byAlias[m.Alias] = m
	}
	if !byAlias["claude-opus"].ExcludedSameFamily || byAlias["claude-opus"].Eligible {
		t.Fatalf("claude-opus should be excluded/ineligible when caller_family=anthropic: %+v", byAlias["claude-opus"])
	}
	if byAlias["codex-gpt"].ExcludedSameFamily || !byAlias["codex-gpt"].Eligible || !byAlias["agy-gemini"].Eligible {
		t.Fatalf("codex-gpt & agy-gemini should be eligible when caller_family=anthropic: %+v", byAlias)
	}

	// verify_models when Magpie is unreachable must return magpie_reachable=false with non-empty magpie_error.
	unreachSvc := makeMCPTestService(t, "http://127.0.0.1:1/v1")
	sendUnreach, recvUnreach, shutUnreach := startTestServer(t, unreachSvc)
	t.Cleanup(shutUnreach)
	sendUnreach(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "verify_models", "arguments": map[string]any{"caller_family": "google"}},
	})
	unreachMsg := recvUnreach()
	if res, _ := unreachMsg["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Fatalf("verify_models unreachable Magpie must return structured ModelsResponse (not isError): %+v", unreachMsg)
	}
	var unreachModels transport.ModelsResponse
	if err := json.Unmarshal([]byte(extractMCPText(t, unreachMsg)), &unreachModels); err != nil {
		t.Fatalf("unmarshal unreachable ModelsResponse: %v", err)
	}
	if unreachModels.MagpieReachable || strings.TrimSpace(unreachModels.MagpieError) == "" {
		t.Fatalf("expected magpie_reachable=false and non-empty magpie_error, got %+v", unreachModels)
	}
}

func TestMCPVerifyCancelMissingIDCreatesZeroSessionDirFiles(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	svc := orchestrator.New(config.DefaultConfig(), store, engine.NewRegistry(), prompts.NewBuilder(""))
	send, recv, shutdown := startTestServer(t, svc)
	t.Cleanup(shutdown)

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "1.0"},
		},
	})
	_ = recv()

	const missingID = "aud_nonexistent_cancel_test"
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_cancel",
			"arguments": map[string]any{"audit_id": missingID},
		},
	})
	assertMCPToolErrorContains(t, recv(), "verify_cancel_nonexistent", missingID)

	entries, err := os.ReadDir(sessDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", sessDir, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, ent := range entries {
			names = append(names, ent.Name())
		}
		t.Fatalf("verify_cancel on missing audit %q created orphan files in sessions dir: %v", missingID, names)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", got)
	}
}

func TestMCPGoldenJSONOutputSchemas(t *testing.T) {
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
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id":       "g1",
						"type":     "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"spec.md"}`},
					}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"FAIL","summary":"missing rollback","derived_invariants":[{"id":"INV-1","description":"rollback","source_ref":"spec.md:1"}],"stage1_plan_checks":[{"requirement":"Check spec","status":"PARTIAL","evidence":"spec.md:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"spec.md:1","summary":"no rollback","evidence":"spec.md:1","counterexample_or_impact":"cannot undo","minimal_fix":"add rollback section"},{"id":"F-002","stage":3,"severity":"HIGH","status":"OPEN","location":"docs/arch.md:1","summary":"missing authz","evidence":"docs/arch.md:1","counterexample_or_impact":"unauthorized","minimal_fix":"add authz check"}]}`,
			}}},
		})
	}))
	t.Cleanup(mock.Close)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte("# Design Spec\n"), 0o600); err != nil {
		t.Fatalf("write spec.md: %v", err)
	}

	svc := makeMCPTestService(t, mock.URL+"/v1")
	send, recv, shutdown := startTestServer(t, svc)
	t.Cleanup(shutdown)

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_ = recv()

	// 1. verify_start golden schema check.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "Golden schema check",
				"audit_type":     "design_or_plan",
				"artifact_paths": []string{"spec.md"},
				"wait_seconds":   20,
			},
		},
	})
	startTxt := extractMCPText(t, recv())
	var startMap map[string]any
	if err := json.Unmarshal([]byte(startTxt), &startMap); err != nil {
		t.Fatalf("unmarshal verify_start raw JSON: %v", err)
	}
	assertObjectKeysWithinStruct(
		t,
		"verify_start AuditResponse",
		startMap,
		reflect.TypeOf(transport.AuditResponse{}),
		[]string{"audit_id", "status", "audit_type", "host_family", "reviewers", "round", "substantive_round", "max_rounds", "verdict", "report", "session_path"},
		[]string{"compact_summary"},
	)
	auditID, _ := startMap["audit_id"].(string)

	// 2. verify_status (detail="compact") golden schema check.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_status",
			"arguments": map[string]any{"audit_id": auditID, "detail": "compact"},
		},
	})
	compactTxt := extractMCPText(t, recv())
	var compactMap map[string]any
	if err := json.Unmarshal([]byte(compactTxt), &compactMap); err != nil {
		t.Fatalf("unmarshal verify_status(compact) raw JSON: %v", err)
	}
	assertObjectKeysWithinStruct(
		t,
		"verify_status(compact) AuditResponse",
		compactMap,
		reflect.TypeOf(transport.AuditResponse{}),
		[]string{"audit_id", "status", "audit_type", "host_family", "reviewers", "round", "substantive_round", "max_rounds", "verdict", "compact_summary", "session_path"},
		[]string{"report", "multi_model_report"},
	)
	csMap, ok := compactMap["compact_summary"].(map[string]any)
	if !ok {
		t.Fatalf("compact_summary not JSON object: %T", compactMap["compact_summary"])
	}
	assertObjectKeysWithinStruct(
		t,
		"verify_status(compact) CompactAuditSummary",
		csMap,
		reflect.TypeOf(transport.CompactAuditSummary{}),
		[]string{"summary", "severity_counts", "blocking_summaries", "suggested_fix_groups", "detail_hint"},
		nil,
	)

	// 3. verify_status (detail="full") golden schema check.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_status",
			"arguments": map[string]any{"audit_id": auditID, "detail": "full"},
		},
	})
	fullTxt := extractMCPText(t, recv())
	var fullMap map[string]any
	if err := json.Unmarshal([]byte(fullTxt), &fullMap); err != nil {
		t.Fatalf("unmarshal verify_status(full) raw JSON: %v", err)
	}
	assertObjectKeysWithinStruct(
		t,
		"verify_status(full) AuditResponse",
		fullMap,
		reflect.TypeOf(transport.AuditResponse{}),
		[]string{"audit_id", "status", "audit_type", "host_family", "reviewers", "round", "substantive_round", "max_rounds", "verdict", "report", "session_path"},
		[]string{"compact_summary"},
	)

	// 4. verify_models golden schema check.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_models",
			"arguments": map[string]any{},
		},
	})
	modelsTxt := extractMCPText(t, recv())
	var modelsMap map[string]any
	if err := json.Unmarshal([]byte(modelsTxt), &modelsMap); err != nil {
		t.Fatalf("unmarshal verify_models raw JSON: %v", err)
	}
	assertObjectKeysWithinStruct(
		t,
		"verify_models ModelsResponse",
		modelsMap,
		reflect.TypeOf(transport.ModelsResponse{}),
		[]string{"host_family", "default_reviewer_count", "default_reverify_scope", "magpie_reachable", "models"},
		[]string{"magpie_error"},
	)
	modelsList, _ := modelsMap["models"].([]any)
	if len(modelsList) == 0 {
		t.Fatalf("expected non-empty models list in verify_models")
	}
	firstModel, ok := modelsList[0].(map[string]any)
	if !ok {
		t.Fatalf("models[0] not object: %T", modelsList[0])
	}
	assertObjectKeysWithinStruct(
		t,
		"verify_models ModelStatusInfo",
		firstModel,
		reflect.TypeOf(transport.ModelStatusInfo{}),
		[]string{"alias", "family", "engine", "model", "api_format", "eligible", "excluded_same_family", "present_in_magpie"},
		nil,
	)
}

func TestMCPVerifyStatusProgressTokenStreaming(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	var sawStatusProgress atomic.Bool
	var turnCount atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		n := turnCount.Add(1)
		if n == 1 || (!sawStatusProgress.Load() && n <= 20) {
			if n > 1 {
				time.Sleep(35 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id":       "call_" + strconv.Itoa(int(n)),
						"type":     "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
					}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"streamed via verify_status","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Stream verify_status progress","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	t.Cleanup(mock.Close)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Stream() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	svc := makeMCPTestService(t, mock.URL+"/v1")
	send, recv, shutdown := startTestServer(t, svc)
	t.Cleanup(shutdown)

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_ = recv()

	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path":       ws,
				"objective":            "Stream verify_status progress",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
				"max_turns":            30,
				"wait_seconds":         0,
			},
		},
	})
	startResp := parseAuditResp(t, recv())
	if startResp.Status != types.JobRunning {
		t.Fatalf("expected running status from verify_start(wait_seconds=0), got %+v", startResp)
	}

	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":  "verify_status",
			"_meta": map[string]any{"progressToken": "status-tok-1"},
			"arguments": map[string]any{
				"audit_id":     startResp.AuditID,
				"wait_seconds": 25,
				"detail":       "full",
			},
		},
	})

	progressSeen := 0
	var terminalStatus transport.AuditResponse
	for {
		msg := recv()
		if method, _ := msg["method"].(string); method == "notifications/progress" {
			params, _ := msg["params"].(map[string]any)
			if tok, _ := params["progressToken"].(string); tok != "status-tok-1" {
				t.Fatalf("unexpected progressToken %q in %+v", tok, msg)
			}
			if act, _ := params["message"].(string); strings.TrimSpace(act) == "" {
				t.Fatalf("empty progress message in %+v", msg)
			}
			progressSeen++
			sawStatusProgress.Store(true)
			continue
		}
		if msg["id"] == float64(3) {
			terminalStatus = parseAuditResp(t, msg)
			break
		}
		t.Fatalf("unexpected RPC frame while waiting for verify_status: %+v", msg)
	}
	if progressSeen < 1 {
		t.Fatalf("expected >=1 notifications/progress during verify_status, got %d", progressSeen)
	}
	if terminalStatus.Status != types.JobCompleted || terminalStatus.Verdict != types.VerdictPass {
		t.Fatalf("expected completed PASS from verify_status, got %+v", terminalStatus)
	}
}

func TestMCPDeadPIDRecoveryViaStatusAndReverify(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		rawBody, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(rawBody), `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id":       "rec_read",
						"type":     "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
					}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"recovered after crash","derived_invariants":[{"id":"INV-1","description":"recovers cleanly","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"Recover interrupted audit","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	t.Cleanup(mock.Close)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Recover() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	now := time.Now().UTC().Add(-2 * time.Minute)
	const deadAuditID = "aud_mcp_dead_pid_rec"
	if err := store.Save(&persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       deadAuditID,
		Status:        types.JobRunning,
		OwnerPID:      99999999,
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: normWS,
		MaxRounds:     3,
		Request: persistence.PersistedAuditSpec{
			WorkspacePath: normWS,
			Objective:     "Recover interrupted audit",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			CallerFamily:  "google",
		},
		ActiveAttempt: &persistence.ActiveAttempt{
			AttemptID: "att_dead_mcp_1",
			StartedAt: now,
		},
		ReviewerOrder: []string{"codex-gpt"},
		Reviewers: map[string]*persistence.ReviewerState{
			"codex-gpt": {
				Model: types.ModelConfig{
					Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat",
				},
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed dead-PID session: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Magpie.BaseURL = mock.URL + "/v1"
	cfg.Models = []types.ModelConfig{
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	svc := orchestrator.New(cfg, store, reg, pb)

	send, recv, shutdown := startTestServer(t, svc)
	t.Cleanup(shutdown)

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_ = recv()

	// 1. verify_status transitions dead-PID JobRunning -> JobInterrupted durably.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_status",
			"arguments": map[string]any{"audit_id": deadAuditID},
		},
	})
	stMsg := recv()
	if res, _ := stMsg["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Fatalf("verify_status dead-PID recovery returned error: %+v", stMsg)
	}
	stResp := parseAuditResp(t, stMsg)
	if stResp.Status != types.JobInterrupted {
		t.Fatalf("expected JobInterrupted status from verify_status, got %+v", stResp)
	}
	reloaded, err := store.Load(deadAuditID)
	if err != nil {
		t.Fatalf("Load after verify_status: %v", err)
	}
	if reloaded.Status != types.JobInterrupted || reloaded.Progress.Status != types.JobInterrupted ||
		reloaded.ActiveAttempt != nil || len(reloaded.AttemptLog) != 1 || reloaded.AttemptLog[0].Status != string(types.JobInterrupted) {
		t.Fatalf("expected finalized interrupted attempt + Progress.Status=interrupted on disk, got status=%s progress=%+v active=%+v log=%+v",
			reloaded.Status, reloaded.Progress, reloaded.ActiveAttempt, reloaded.AttemptLog)
	}

	// 2. verify_reverify recovers interrupted audit and converges to PASS over JSON-RPC.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_reverify",
			"arguments": map[string]any{
				"audit_id":             deadAuditID,
				"author_response":      "Resuming after process crash",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
				"wait_seconds":         20,
			},
		},
	})
	revMsg := recv()
	if res, _ := revMsg["result"].(map[string]any); res == nil || res["isError"] == true {
		t.Fatalf("verify_reverify recovery returned error: %+v", revMsg)
	}
	revResp := parseAuditResp(t, revMsg)
	if revResp.Status != types.JobCompleted || revResp.Verdict != types.VerdictPass {
		t.Fatalf("expected verify_reverify recovery to complete PASS, got %+v", revResp)
	}
}

func TestPhase8MCPUnifiedCompactionSchemaAndRedaction(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	// 1. Direct MCP compactProjectResponse + marshalAndRedactResult retains F-014 and F-007 fields
	//    without double-stripping established metadata, while preserving detail="full" truncation hints.
	entities := make([]types.BusinessEntitySummary, 12)
	for i := range entities {
		entities[i] = types.BusinessEntitySummary{
			ID:            fmt.Sprintf("ent_%02d", i),
			Name:          fmt.Sprintf("Order%02d", i),
			Module:        "internal/orders",
			States:        []string{"NEW", "PAID"},
			EpistemicTier: types.EpistemicStronglySupported,
		}
	}
	cost := 0.042
	fullResp := &transport.ProjectResponse{
		Action:        transport.ProjectActionDiscover,
		WorkspaceHash: "ws_phase8_mcp_compact",
		GraphSummary: &types.KnowledgeGraphSummary{
			WorkspaceHash:            "ws_phase8_mcp_compact",
			Generation:               3,
			DenyPolicyDigest:         "sha256:denypolicydigest123",
			Complete:                 true,
			AuthoritativeEnumeration: true,
			FileCount:                12,
			NodeCount:                40,
			EdgeCount:                28,
		},
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_phase8_mcp_compact",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				Entities:         entities,
				ScannedFileCount: 12,
				ScanCoverage: &types.WorkflowScanCoverage{
					TotalCandidateFiles: 15,
					ScannedFileCount:    12,
					SkippedByDenyCount:  3,
					DeniedSubtreePruned: true,
				},
			},
		},
		DiscoverySummary: &types.DiscoveryRankingSummary{
			MandatoryCorrections: 1,
			OptionalImprovements: 2,
			ValuableImprovements: 1,
			ProductOpportunities: 1,
			SpeculativeIdeas:     0,
		},
		Opportunities: []types.DiscoveryOpportunity{
			{
				ID:                  "opp_val_1",
				Title:               "Add unit tests for internal/api",
				Perspective:         types.PerspectiveReliability,
				ActionTier:          types.ActionTierOptionalImprovement,
				Bucket:              types.BucketValuableImprovement,
				EpistemicTier:       types.EpistemicConfirmed,
				WhatIsMissing:       "Unit tests missing",
				WhyItMatters:        "Prevents regressions",
				EvidenceRefs:        []string{"internal/api/handler.go:10"},
				RecommendedSolution: "Add deterministic unit tests in internal/api.",
				VerificationMethod:  "go test -race ./internal/api/...",
				PriorityScore:       88.5,
			},
			{
				ID:                  "opp_prod_1",
				Title:               "Expose bulk export API",
				Perspective:         types.PerspectiveProductOpportunities,
				ActionTier:          types.ActionTierOptionalImprovement,
				Bucket:              types.BucketProductOpportunity,
				EpistemicTier:       types.EpistemicInferred,
				WhatIsMissing:       "Batch export endpoint",
				WhyItMatters:        "Improves developer ergonomics",
				EvidenceRefs:        []string{"internal/api/handler.go:25"},
				RecommendedSolution: "Add POST /export endpoint with pagination.",
				VerificationMethod:  "Add handler integration test for batch export.",
				PriorityScore:       72.0,
			},
		},
		ModelReasoning: &types.ModelReasoningSummary{
			Mode:                 "independent_multi_model",
			NoveltyKey:           "nov_sha256_phase8_keep",
			StaticConfirmedCount: 1,
			ModelInferredCount:   1,
			CallsUsed:            2,
		},
		CostLedger: &types.CostLedgerSnapshot{
			BudgetUSD: 0.25,
			SpentUSD:  0.042,
			Entries: []types.CostEntry{
				{
					AttemptID:   "att_1",
					Provider:    "openai",
					Model:       "gpt-5.4",
					ActualUSD:   0.042,
					ReservedUSD: 0.05,
				},
			},
		},
		EstimatedCostUSD:          &cost,
		KnowledgeQuality:          &types.KnowledgeQualityReport{SemanticEdgeCount: 14},
		SuppressedRecommendations: []types.SuppressedRecommendation{{OpportunityID: "sup_1", Title: "Suppressed item", Reason: "suppressed_by_accepted_decision"}},
		ReasoningTrace:            []types.ReasoningLayerRecord{{Layer: "static_graph", Status: "executed"}},
		Warnings:                  []string{"advisory_warning"},
	}

	// Shared single orchestrator compaction path used by both service and MCP (F-003).
	compacted := orchestrator.CompactProjectResponse(fullResp)
	jsonText, err := marshalAndRedactResult(compacted)
	if err != nil {
		t.Fatalf("marshalAndRedactResult(compacted): %v", err)
	}
	fullJSONText, err := marshalAndRedactResult(fullResp)
	if err != nil {
		t.Fatalf("marshalAndRedactResult(fullResp): %v", err)
	}
	var decoded, decodedFull map[string]any
	if err := json.Unmarshal([]byte(jsonText), &decoded); err != nil {
		t.Fatalf("unmarshal compacted MCP JSON: %v\n%s", err, jsonText)
	}
	if err := json.Unmarshal([]byte(fullJSONText), &decodedFull); err != nil {
		t.Fatalf("unmarshal full MCP JSON: %v\n%s", err, fullJSONText)
	}
	// F-003 compact vs full parity assertions:
	// Compact omits cost_ledger.entries, graph_summary.deny_policy_digest, and model_reasoning.novelty_key
	// while preserving totals, bounded business_workflows, top-level summary/telemetry fields, and F-007 metadata.
	clMap, _ := decoded["cost_ledger"].(map[string]any)
	if _, hasEntries := clMap["entries"]; hasEntries {
		t.Fatalf("F-003 compact MCP JSON must omit cost_ledger.entries: %+v", clMap)
	}
	if clMap["spent_usd"] != float64(0.042) || clMap["budget_usd"] != float64(0.25) {
		t.Fatalf("F-003 compact MCP JSON must preserve cost_ledger totals: %+v", clMap)
	}
	gsMap, _ := decoded["graph_summary"].(map[string]any)
	if _, hasDigest := gsMap["deny_policy_digest"]; hasDigest {
		t.Fatalf("F-003 compact MCP JSON must omit graph_summary.deny_policy_digest: %+v", gsMap)
	}
	mrMap, _ := decoded["model_reasoning"].(map[string]any)
	if _, hasNK := mrMap["novelty_key"]; hasNK {
		t.Fatalf("F-003 compact MCP JSON must omit model_reasoning.novelty_key: %+v", mrMap)
	}
	// Full JSON must retain all 3 fields!
	fullCL, _ := decodedFull["cost_ledger"].(map[string]any)
	if fullEntries, _ := fullCL["entries"].([]any); len(fullEntries) != 1 {
		t.Fatalf("F-003 full MCP JSON must retain cost_ledger.entries: %+v", fullCL)
	}
	fullGS, _ := decodedFull["graph_summary"].(map[string]any)
	if fullGS["deny_policy_digest"] != "sha256:denypolicydigest123" {
		t.Fatalf("F-003 full MCP JSON must retain graph_summary.deny_policy_digest: %+v", fullGS)
	}
	fullMR, _ := decodedFull["model_reasoning"].(map[string]any)
	if fullMR["novelty_key"] != "nov_sha256_phase8_keep" {
		t.Fatalf("F-003 full MCP JSON must retain model_reasoning.novelty_key: %+v", fullMR)
	}
	// Named top-level fields must be preserved in compact mode.
	for _, key := range []string{"knowledge_quality", "suppressed_recommendations", "reasoning_trace", "estimated_cost_usd", "warnings"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("F-003 compact MCP JSON dropped required top-level field %q: %+v", key, decoded)
		}
	}
	uMap, _ := decoded["understanding"].(map[string]any)
	bwMap, _ := uMap["business_workflows"].(map[string]any)
	bwEnts, _ := bwMap["entities"].([]any)
	if len(bwEnts) != 5 {
		t.Fatalf("compact MCP business_workflows.entities = %d, want 5 (canonical orchestrator cap)", len(bwEnts))
	}
	nextAction, _ := decoded["next_action"].(string)
	if !strings.Contains(nextAction, `detail="full"`) {
		t.Fatalf("expected detail=\"full\" hint in next_action when business_workflows truncated, got %q", nextAction)
	}
	opps, _ := decoded["opportunities"].([]any)
	if len(opps) != 2 {
		t.Fatalf("compact MCP opportunities = %d, want 2", len(opps))
	}
	opp0, _ := opps[0].(map[string]any)
	opp1, _ := opps[1].(map[string]any)
	if refs, _ := opp0["evidence_refs"].([]any); len(refs) != 1 || refs[0] != "internal/api/handler.go:10" {
		t.Fatalf("F-014 compact MCP dropped evidence_refs: %+v", opp0)
	}
	if opp0["recommended_solution"] != "Add deterministic unit tests in internal/api." {
		t.Fatalf("F-014 compact MCP dropped recommended_solution: %+v", opp0)
	}
	if opp0["verification_method"] != "go test -race ./internal/api/..." {
		t.Fatalf("F-014 compact MCP dropped verification_method: %+v", opp0)
	}
	// F-007 dual legacy + 4-bucket compatibility assertions.
	if opp0["action_tier"] != "optional_improvement" || opp0["recommendation_bucket"] != "valuable_improvement" {
		t.Fatalf("F-007 opp0 mismatch: action_tier=%v recommendation_bucket=%v", opp0["action_tier"], opp0["recommendation_bucket"])
	}
	if opp1["action_tier"] != "optional_improvement" || opp1["recommendation_bucket"] != "product_opportunity" {
		t.Fatalf("F-007 opp1 mismatch: action_tier=%v recommendation_bucket=%v", opp1["action_tier"], opp1["recommendation_bucket"])
	}
	dsMap, _ := decoded["discovery_summary"].(map[string]any)
	if dsMap["optional_improvements"] != float64(2) ||
		dsMap["valuable_improvements"] != float64(1) ||
		dsMap["product_opportunities"] != float64(1) {
		t.Fatalf("F-007 discovery_summary mismatch: %+v", dsMap)
	}

	// 2. End-to-end live MCP stdio verify_project(discover, detail="compact" vs detail="full")
	//    verifying single-path compaction wire parity across orchestrator + MCP server.
	ws := makeSyntheticGoRepo(t)
	sessionsDir := filepath.Join(t.TempDir(), "phase8_compact_sessions")
	svc := makeLazyMCPTestService(t, "http://127.0.0.1:1/v1", sessionsDir)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-phase8"))

	discFrame := callMCPToolSync(t, h, 1, "verify_project", map[string]any{
		"action":         "discover",
		"workspace_path": ws,
		"detail":         "compact",
	})
	discResp := parseProjectResp(t, discFrame.Raw)
	discWire := extractMCPText(t, discFrame.Raw)
	if discResp.GraphSummary == nil || strings.TrimSpace(discResp.GraphSummary.DenyPolicyDigest) != "" || strings.Contains(discWire, `"deny_policy_digest"`) {
		t.Fatalf("F-003 end-to-end compact discover must omit graph_summary.deny_policy_digest: %+v\nwire:\n%s", discResp.GraphSummary, discWire)
	}
	discFullFrame := callMCPToolSync(t, h, 2, "verify_project", map[string]any{
		"action":         "discover",
		"workspace_path": ws,
		"detail":         "full",
	})
	discFullResp := parseProjectResp(t, discFullFrame.Raw)
	if discFullResp.GraphSummary == nil || strings.TrimSpace(discFullResp.GraphSummary.DenyPolicyDigest) == "" {
		t.Fatalf("F-003 end-to-end full discover must retain graph_summary.deny_policy_digest: %+v", discFullResp.GraphSummary)
	}
	if discResp.DiscoverySummary == nil {
		t.Fatalf("end-to-end compact discover missing discovery_summary")
	}
	if discResp.DiscoverySummary.OptionalImprovements != discResp.DiscoverySummary.ValuableImprovements+discResp.DiscoverySummary.ProductOpportunities {
		t.Fatalf("F-007 invariant broken: optional=%d != valuable=%d + product=%d",
			discResp.DiscoverySummary.OptionalImprovements,
			discResp.DiscoverySummary.ValuableImprovements,
			discResp.DiscoverySummary.ProductOpportunities)
	}
	if len(discResp.Opportunities) == 0 {
		t.Fatalf("end-to-end compact discover returned 0 opportunities")
	}
	sawConciseEvidenceAndSol := false
	for _, o := range discResp.Opportunities {
		if !o.Bucket.IsValid() || !o.ActionTier.IsValid() {
			t.Fatalf("F-007 end-to-end compact opportunity missing bucket or action_tier: %+v", o)
		}
		if len(o.EvidenceRefs) > 0 && strings.TrimSpace(o.RecommendedSolution) != "" {
			sawConciseEvidenceAndSol = true
		}
	}
	if !sawConciseEvidenceAndSol {
		t.Fatalf("F-014 end-to-end compact discover stripped evidence_refs/recommended_solution: %+v", discResp.Opportunities)
	}

	// Default improve via MCP remains $0 static read-only (never writes persistent graph files).
	impSessDir := filepath.Join(t.TempDir(), "phase8_improve_readonly_sessions")
	impSvc := makeLazyMCPTestService(t, "http://127.0.0.1:1/v1", impSessDir)
	impH := startRawMCPHarness(t, NewServer(impSvc, "2.0.0-phase8"))
	impFrame := callMCPToolSync(t, impH, 1, "verify_project", map[string]any{
		"action":         "improve",
		"workspace_path": ws,
		"detail":         "compact",
	})
	impResp := parseProjectResp(t, impFrame.Raw)
	if impResp.Improvement == nil || !impResp.Improvement.ReadOnly || !impResp.Improvement.AdvisoryOnly || impResp.Improvement.DeepModeExecuted {
		t.Fatalf("unexpected default compact improve response: %+v", impResp.Improvement)
	}
	if _, statErr := os.Stat(impSessDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("default MCP improve must not create persistent sessions dir %s (stat err=%v)", impSessDir, statErr)
	}

	// 3. Secret redaction via marshalAndRedactResult covers all new Phase 8 response fields.
	const (
		skSecret     = "sk-proj-Phase8MCPSecretKey1234567890ABCD"
		ghpSecret    = "ghp_Phase8MCPGitHubToken1234567890AB"
		bearerSecret = "Phase8MCPBearerToken987654321"
	)
	secretPayload := map[string]any{
		"project": &transport.ProjectResponse{
			Action: transport.ProjectActionImprove,
			Improvement: &types.ImprovementReport{
				ReadOnly:         true,
				AdvisoryOnly:     true,
				DeepModeExecuted: true,
				DeepModeStages: []types.DeepImproveStageStatus{{
					Stage:  "primary_analysis",
					Status: "executed",
					Reason: "key " + skSecret,
				}},
				ModelDisagreements: []types.ModelDisagreement{{
					ID:              "dis_1",
					Topic:           "Auth " + ghpSecret,
					Stance:          "CHALLENGE",
					PrimaryPosition: "Authorization: Bearer " + bearerSecret,
					PeerPosition:    "Use " + skSecret,
					EvidenceRefs:    []string{"auth.go:1 " + ghpSecret},
					Resolution:      "resolved Authorization: Bearer " + bearerSecret,
				}},
				PrimaryAdjudications: []types.ProposalAdjudication{{
					ProposalID:  "prop_1",
					Title:       "Fix " + skSecret,
					Disposition: "accepted",
					Rationale:   "Authorization: Bearer " + bearerSecret,
				}},
				SuppressedRecommendations: []types.SuppressedRecommendation{{
					OpportunityID:          "opp_acc",
					Title:                  "Already accepted",
					SuppressedByDecisionID: "dec_1",
					Reason:                 "suppressed_by_accepted_decision",
					AcceptanceReason:       "accepted because " + ghpSecret,
				}},
				KnowledgeQuality: types.KnowledgeQualityReport{
					RecurringRootCauses: []types.RecurringRootCauseSummary{{
						RootCause:     "missing guard " + skSecret,
						AffectedPaths: []string{"pkg/" + ghpSecret},
					}},
					ArchitecturalTrend: &types.ArchitecturalTrendSummary{
						Status:  "degrading",
						Summary: "trend with Authorization: Bearer " + bearerSecret,
					},
					RollbackHotspotModules:            []string{"mod-" + ghpSecret},
					UnimplementedBaselineRequirements: []string{"req-" + skSecret},
					HistoricalTradeoffs: []types.HistoricalTradeoffSummary{{
						DecisionID:        "dec_1",
						Outcome:           "ACCEPT",
						Rationale:         "rationale " + skSecret,
						AcceptanceReasons: map[string]string{"rec-" + ghpSecret: "why Authorization: Bearer " + bearerSecret},
						RejectionReasons:  map[string]string{"alt-" + skSecret: "why " + ghpSecret},
					}},
				},
			},
			Understanding: &types.ProjectUnderstanding{
				BusinessWorkflows: &types.BusinessWorkflowMap{
					ScanCoverage: &types.WorkflowScanCoverage{
						AbstainedByDetector: map[string]string{"det": "skipped " + skSecret},
					},
				},
			},
		},
		"decide": &transport.DecideResponse{
			AuditID: "aud_p8",
			Decision: &types.DecisionRecord{
				ID:                            "dec_p8",
				AcceptedRecommendationReasons: map[string]string{"key-" + ghpSecret: "Authorization: Bearer " + bearerSecret},
			},
		},
		"tasks": &transport.TasksResponse{
			AuditID: "aud_p8",
			WorkflowCoordination: &types.TaskWorkflowCoordination{
				PerTaskGuidance: map[string]types.TaskActionGuidance{
					"task_1": {
						TaskID:           "task_1",
						NextStep:         "verify " + skSecret,
						ReReviewPlanText: "plan " + ghpSecret,
						Milestones: &types.TaskVerificationMilestones{
							InvalidatedReason: "Authorization: Bearer " + bearerSecret,
						},
					},
				},
			},
		},
	}
	redactedOut, rerr := marshalAndRedactResult(secretPayload)
	if rerr != nil {
		t.Fatalf("marshalAndRedactResult(secretPayload): %v", rerr)
	}
	if !strings.Contains(redactedOut, sandbox.RedactionMarker) {
		t.Fatalf("expected redaction marker %q in redacted Phase 8 MCP payload", sandbox.RedactionMarker)
	}
	for _, secret := range []string{skSecret, ghpSecret, bearerSecret} {
		if strings.Contains(redactedOut, secret) {
			t.Fatalf("Phase 8 MCP payload leaked secret %q:\n%s", secret, redactedOut)
		}
	}
}

func TestMCPProductionCallerSessionBindingObjectiveGrants(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	cases := []struct {
		name               string
		grantHostSessionID string
		envCallerSessionID string
		wantBoundSessionID string
		wantExplicitAllow  bool
	}{
		{
			name:               "matching_env_session_binds_session_grant",
			grantHostSessionID: "sess_prod_mcp_01",
			envCallerSessionID: "  sess_prod_mcp_01  ",
			wantBoundSessionID: "sess_prod_mcp_01",
			wantExplicitAllow:  true,
		},
		{
			name:               "mismatched_env_session_rejects_session_grant",
			grantHostSessionID: "sess_prod_mcp_01",
			envCallerSessionID: "sess_other_mcp_02",
			wantBoundSessionID: "sess_other_mcp_02",
			wantExplicitAllow:  false,
		},
		{
			name:               "missing_env_session_rejects_session_grant",
			grantHostSessionID: "sess_prod_mcp_01",
			envCallerSessionID: "",
			wantBoundSessionID: "",
			wantExplicitAllow:  false,
		},
		{
			name:               "missing_env_session_preserves_workspace_bound_tty_grant",
			grantHostSessionID: "",
			envCallerSessionID: "",
			wantBoundSessionID: "",
			wantExplicitAllow:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(CallerSessionIDEnvVar, tc.envCallerSessionID)

			ws := makeSyntheticGoRepo(t)
			appPath := filepath.Join(ws, "app.go")
			if err := os.WriteFile(appPath, []byte("package app\nfunc Run() string { return \"v1\" }\n"), 0o600); err != nil {
				t.Fatalf("write app.go: %v", err)
			}
			canonWS, wsHash, err := config.WorkspaceIdentity(ws)
			if err != nil {
				t.Fatalf("WorkspaceIdentity: %v", err)
			}

			sessionsDir := filepath.Join(t.TempDir(), "mcp_f001_sessions")
			store, err := session.NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}
			const auditID = "aud_mcp_f001_session_bind"
			now := time.Now().UTC()
			if err := store.Save(&persistence.Session{
				AuditID:       auditID,
				AuditType:     types.AuditCodeDelivery,
				WorkspacePath: canonWS,
				Status:        types.JobCompleted,
				LatestVerdict: types.VerdictFail,
				TotalRounds:   1,
				CreatedAt:     now,
				UpdatedAt:     now,
			}); err != nil {
				t.Fatalf("save audit session: %v", err)
			}

			svc := makeLazyMCPTestService(t, "http://127.0.0.1:1/v1", sessionsDir)
			grant, err := svc.ExecutionLeaseStore().SaveObjectiveGrant(&types.ObjectiveGrantRecord{
				DefaultAuditID:    auditID,
				HostSessionID:     tc.grantHostSessionID,
				WorkspaceHash:     wsHash,
				WorkspacePath:     canonWS,
				ObjectiveSummary:  "Update app.go under MCP stdio production caller session binding",
				PromptDigest:      types.SHA256Hex([]byte("Update app.go under MCP stdio production caller session binding")),
				AllowedScopePaths: []string{"app.go"},
				IssuedBy:          "host_authenticated_launcher",
				HostFormat:        "codex",
				IssuedAt:          now,
				ExpiresAt:         now.Add(2 * time.Hour),
			})
			if err != nil {
				t.Fatalf("SaveObjectiveGrant: %v", err)
			}

			// Exercise the exact production binding path used by `crossverify mcp` (`runMCP`).
			srv := NewProductionServer(svc, "2.0.0-contract", nil)
			if got := svc.CallerSessionID(); got != tc.wantBoundSessionID {
				t.Fatalf("CallerSessionID() = %q, want %q", got, tc.wantBoundSessionID)
			}

			h := startRawMCPHarness(t, srv)

			// 1. Real MCP initialize handshake over stdio.
			h.writeJSON(t, map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "initialize",
				"params": map[string]any{
					"protocolVersion": "2025-03-26",
					"clientInfo":      map[string]any{"name": "codex", "version": "1.0"},
				},
			})
			initFrame, ok := h.readFrame(t)
			if !ok {
				t.Fatalf("expected initialize response, got EOF")
			}
			if initFrame.RawID != "1" || initFrame.Raw["error"] != nil {
				t.Fatalf("unexpected initialize frame: %+v", initFrame.Raw)
			}
			if got := svc.CallerSessionID(); got != tc.wantBoundSessionID {
				t.Fatalf("initialize mutated CallerSessionID(): got %q, want %q", got, tc.wantBoundSessionID)
			}

			// 2. Explicit objective_grant_id via MCP tools/call verify_tasks(action="create").
			explicitFrame := callMCPToolSync(t, h, 2, "verify_tasks", map[string]any{
				"action":             "create",
				"audit_id":           auditID,
				"title":              "Explicit grant task over stdio MCP",
				"objective_grant_id": grant.GrantID,
				"affected_files":     []string{"app.go"},
				"verification_mode":  string(types.TaskVerifyIndependentReviewOnly),
			})
			resExplicit, _ := explicitFrame.Raw["result"].(map[string]any)
			isErrExplicit, _ := resExplicit["isError"].(bool)
			if tc.wantExplicitAllow {
				if isErrExplicit {
					t.Fatalf("expected explicit verify_tasks(create) to succeed, got isError=true: %+v", explicitFrame.Raw)
				}
				resp, _ := parseTasksResp(t, explicitFrame.Raw)
				if resp.Task == nil ||
					resp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
					resp.Task.ObjectiveGrantID != grant.GrantID {
					t.Fatalf("expected user_authorized_request bound to %s, got %+v", grant.GrantID, resp.Task)
				}
			} else {
				txt := extractMCPText(t, explicitFrame.Raw)
				if !isErrExplicit || !strings.Contains(strings.ToLower(txt), "host session") {
					t.Fatalf("expected isError=true citing host session rejection, got isError=%v text=%q raw=%+v", isErrExplicit, txt, explicitFrame.Raw)
				}
			}

			// 3. Implicit audit-scoped lookup (omitting objective_grant_id) over stdio MCP.
			implicitFrame := callMCPToolSync(t, h, 3, "verify_tasks", map[string]any{
				"action":            "create",
				"audit_id":          auditID,
				"title":             "Implicit grant lookup task over stdio MCP",
				"affected_files":    []string{"app.go"},
				"verification_mode": string(types.TaskVerifyIndependentReviewOnly),
			})
			impResp, _ := parseTasksResp(t, implicitFrame.Raw)
			if impResp.Task == nil {
				t.Fatalf("expected task in implicit verify_tasks(create) response: %+v", implicitFrame.Raw)
			}
			if tc.wantExplicitAllow {
				if impResp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest || impResp.Task.ObjectiveGrantID != grant.GrantID {
					t.Fatalf("expected implicit lookup to bind %s as user_authorized_request, got %+v", grant.GrantID, impResp.Task)
				}
			} else {
				if impResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent || impResp.Task.ObjectiveGrantID != "" {
					t.Fatalf("expected implicit lookup not to auto-bind session grant %s, got %+v", grant.GrantID, impResp.Task)
				}
			}
		})
	}
}
