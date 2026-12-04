package mcpserver

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDispatchRegisteredTool(t *testing.T) {
	d := NewDispatcher()
	d.Register(ToolSpec{
		Name:     "echo",
		Required: []string{"text"},
		Allowed:  []string{"text"},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return map[string]any{"echo": args["text"]}, nil
		},
	})
	resp := d.Call(context.Background(), RPCRequest{
		ID:     1,
		Method: "tools/call",
		Name:   "echo",
		Params: json.RawMessage(`{"text":"hello"}`),
	})
	if resp.Error != nil {
		t.Fatalf("unexpected error: %+v", resp.Error)
	}
	m, ok := resp.Result.(map[string]any)
	if !ok || m["echo"] != "hello" {
		t.Fatalf("unexpected result: %+v", resp.Result)
	}
}
