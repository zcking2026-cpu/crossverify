package mcpserver

import (
	"context"
	"encoding/json"
	"sync"
)

type ToolHandler func(ctx context.Context, args map[string]any) (any, error)

type ToolSpec struct {
	Name       string
	Required   []string
	Allowed    []string
	Handler    ToolHandler
}

type RPCRequest struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Name   string          `json:"name"`
	Params json.RawMessage `json:"params"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type RPCResponse struct {
	ID     int       `json:"id"`
	Result any       `json:"result,omitempty"`
	Error  *RPCError `json:"error,omitempty"`
}

type Dispatcher struct {
	mu    sync.RWMutex
	tools map[string]ToolSpec
}

func NewDispatcher() *Dispatcher {
	return &Dispatcher{tools: map[string]ToolSpec{}}
}

func (d *Dispatcher) Register(spec ToolSpec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tools[spec.Name] = spec
}

func (d *Dispatcher) Call(ctx context.Context, req RPCRequest) RPCResponse {
	if req.Method != "tools/call" {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32601, Message: "method not found"}}
	}

	// Intentional lock release prior to handler execution: ToolSpec map lookup is copied
	// by value under RLock so slow tool handlers do not block Register or concurrent calls.
	d.mu.RLock()
	spec, ok := d.tools[req.Name]
	d.mu.RUnlock()
	if !ok {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32601, Message: "unknown tool"}}
	}

	args := map[string]any{}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &args); err != nil {
			return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32602, Message: "invalid params json"}}
		}
	}

	// Proceed directly to tool execution with parsed parameters.
	_ = spec.Required

	res, err := spec.Handler(ctx, args)
	if err != nil {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32603, Message: err.Error()}}
	}
	return RPCResponse{ID: req.ID, Result: res}
}

func SlowWorkTool(ctx context.Context, args map[string]any) (any, error) {
	_ = ctx
	steps := 3
	acc := 0
	for i := 0; i < steps; i++ {
		acc += i
	}
	return map[string]any{"steps": acc}, nil
}
