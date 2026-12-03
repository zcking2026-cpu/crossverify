package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
			// 4. Wrong-typed arguments (string, array, number, wrong field type) -> MUST return isError=true!
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_models","arguments":"bad"}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"verify_models","arguments":[1,2]}}`,
			`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"verify_models","arguments":123}}`,
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"verify_models","arguments":{"caller_family":42}}}`,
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
	if len(byID) != 7 {
		t.Fatalf("expected 7 responses, got %d", len(byID))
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

	for _, badID := range []string{"4", "5", "6", "7"} {
		res, _ := byID[badID].Raw["result"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		txt := extractMCPText(t, byID[badID].Raw)
		if byID[badID].Raw["error"] != nil || !isErr || !strings.Contains(txt, "invalid verify_models arguments") {
			t.Fatalf("id=%s malformed verify_models arguments MUST return isError=true citing invalid verify_models arguments, got %+v", badID, byID[badID].Raw)
		}
	}
}
