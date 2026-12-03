package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type Server struct {
	svc     *orchestrator.Service
	version string

	mu         sync.RWMutex
	clientName string
	writeMu    sync.Mutex
}

func NewServer(svc *orchestrator.Service, version string) *Server {
	if version == "" {
		version = "1.1.0"
	}
	return &Server{svc: svc, version: version}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

func (s *Server) writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = w.Write(b)
	return err
}

func (s *Server) getClientName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clientName
}

func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	reader := bufio.NewReaderSize(r, 128*1024)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			var req rpcRequest
			if uerr := json.Unmarshal([]byte(trimmed), &req); uerr != nil {
				_ = s.writeJSON(w, rpcResponse{
					JSONRPC: "2.0",
					Error:   &rpcError{Code: -32700, Message: "parse error: " + uerr.Error()},
				})
			} else {
				// Notifications (no ID) require no response.
				isNotification := len(req.ID) == 0 || string(req.ID) == "null"
				switch req.Method {
				case "initialize":
					s.handleInitialize(w, req)
				case "notifications/initialized", "notifications/cancelled":
					// No-op notification
				case "ping":
					if !isNotification {
						_ = s.writeJSON(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
					}
				case "tools/list":
					_ = s.writeJSON(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefinitions()}})
				case "tools/call":
					wg.Add(1)
					go func(r rpcRequest) {
						defer wg.Done()
						s.handleToolCall(ctx, w, r)
					}(req)
				default:
					if !isNotification {
						_ = s.writeJSON(w, rpcResponse{
							JSONRPC: "2.0",
							ID:      req.ID,
							Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
						})
					}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func (s *Server) handleInitialize(w io.Writer, req rpcRequest) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
		ClientInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
	}
	_ = json.Unmarshal(req.Params, &params)
	if params.ClientInfo.Name != "" {
		s.mu.Lock()
		s.clientName = params.ClientInfo.Name
		s.mu.Unlock()
	}
	proto := params.ProtocolVersion
	if proto == "" {
		proto = "2025-03-26"
	}
	_ = s.writeJSON(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"protocolVersion": proto,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    "crossverify",
				"version": s.version,
			},
		},
	})
}

func (s *Server) handleToolCall(ctx context.Context, w io.Writer, req rpcRequest) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      struct {
			ProgressToken any `json:"progressToken,omitempty"`
		} `json:"_meta,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		_ = s.writeJSON(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
		})
		return
	}
	if len(params.Arguments) == 0 {
		params.Arguments = []byte("{}")
	}

	var onProgress engine.ProgressCallback
	if params.Meta.ProgressToken != nil {
		token := params.Meta.ProgressToken
		onProgress = func(snap types.ProgressSnapshot) {
			p := map[string]any{
				"progressToken": token,
				"progress":      snap.Turn,
				"message":       snap.Activity,
			}
			if snap.MaxTurns > 0 {
				p["total"] = snap.MaxTurns
			}
			_ = s.writeJSON(w, rpcNotification{
				JSONRPC: "2.0",
				Method:  "notifications/progress",
				Params:  p,
			})
		}
	}

	replyTool := func(result any, err error) {
		if err != nil {
			_ = s.writeJSON(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				},
			})
			return
		}
		pretty, _ := json.MarshalIndent(result, "", "  ")
		_ = s.writeJSON(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(pretty)}},
			},
		})
	}

	switch params.Name {
	case "verify_start":
		var arg transport.StartAuditRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_start arguments: %w", err))
			return
		}
		resp, err := s.svc.StartAudit(ctx, arg, s.getClientName(), onProgress)
		replyTool(resp, err)

	case "verify_status":
		var arg transport.StatusRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_status arguments: %w", err))
			return
		}
		wait := 25
		if arg.WaitSeconds != nil {
			wait = *arg.WaitSeconds
		}
		detail := strings.TrimSpace(arg.Detail)
		if detail == "" {
			detail = "compact"
		}
		resp, err := s.svc.GetStatusWithDetail(ctx, arg.AuditID, wait, detail, onProgress)
		replyTool(resp, err)

	case "verify_reverify":
		var arg transport.ReverifyRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_reverify arguments: %w", err))
			return
		}
		resp, err := s.svc.Reverify(ctx, arg, onProgress)
		replyTool(resp, err)

	case "verify_cancel":
		var arg transport.CancelRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_cancel arguments: %w", err))
			return
		}
		resp, err := s.svc.Cancel(arg.AuditID)
		replyTool(resp, err)

	case "verify_models":
		var arg transport.ModelsRequest
		if trimmed := bytes.TrimSpace(params.Arguments); len(trimmed) > 0 {
			if bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
				replyTool(nil, fmt.Errorf("invalid verify_models arguments: expected JSON object"))
				return
			}
			var rawFields map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &rawFields); err != nil {
				replyTool(nil, fmt.Errorf("invalid verify_models arguments: %w", err))
				return
			}
			for key, rawVal := range rawFields {
				if strings.EqualFold(key, "caller_family") && bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
					replyTool(nil, fmt.Errorf("invalid verify_models arguments: caller_family must be a string, not null"))
					return
				}
			}
			if err := json.Unmarshal(trimmed, &arg); err != nil {
				replyTool(nil, fmt.Errorf("invalid verify_models arguments: %w", err))
				return
			}
		}
		resp, err := s.svc.ListModels(ctx, arg.CallerFamily, s.getClientName())
		replyTool(resp, err)

	default:
		replyTool(nil, fmt.Errorf("unknown tool %q", params.Name))
	}
}

func toolDefinitions() []map[string]any {
	hostCmdSchema := map[string]any{
		"type": "array",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command":   map[string]any{"type": "string"},
				"argv":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional exact argv list for unambiguous verification matching."},
				"exit_code": map[string]any{"type": "integer"},
				"output":    map[string]any{"type": "string"},
			},
			"required": []string{"command", "exit_code"},
		},
	}

	optionSchema := map[string]any{
		"type":        "array",
		"minItems":    2,
		"description": "Authoritative candidate options for audit_type='option_selection' (>=2 unique IDs; each requires at least one of title or summary; omit host preference for blind evaluation).",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":      map[string]any{"type": "string", "description": "Unique option identifier (e.g. 'A', 'B', 'C')."},
				"title":   map[string]any{"type": "string", "description": "Short option title (optional if summary is provided)."},
				"summary": map[string]any{"type": "string", "description": "Option summary (optional if title is provided)."},
			},
			"required": []string{"id"},
		},
	}

	return []map[string]any{
		{
			"name":        "verify_start",
			"description": "Start an independent cross-model verification audit (code_delivery, design_or_plan, general_artifact, or blind option_selection). Waits up to wait_seconds (default 25s) and returns either the final report or status='running' + audit_id for polling via verify_status.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_path":       map[string]any{"type": "string", "description": "Absolute path to the repository/workspace root."},
					"objective":            map[string]any{"type": "string", "description": "Neutral 1-3 sentence statement of what is being verified (never reveal host preference in option_selection)."},
					"audit_type":           map[string]any{"type": "string", "enum": []string{"code_delivery", "design_or_plan", "general_artifact", "option_selection"}},
					"delivery_mode":        map[string]any{"type": "string", "enum": []string{"pre_commit", "committed"}, "description": "For code_delivery: 'pre_commit' (default; audits committed + staged + working tree and exempts post-review git commit/push/PR/merge steps) or 'committed' (audits committed branch history)."},
					"artifact_paths":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Workspace-relative paths of design docs/plans/artifacts under review."},
					"artifact_text":        map[string]any{"type": "string", "description": "Inline artifact text when not yet saved to disk."},
					"plan_path":            map[string]any{"type": "string", "description": "Workspace-relative path to plan/spec for code_delivery compliance check."},
					"plan_text":            map[string]any{"type": "string", "description": "Inline plan or acceptance criteria for code_delivery."},
					"diff_base":            map[string]any{"type": "string", "description": "Git base ref or 'uncommitted'/'staged' for code_delivery."},
					"focus_paths":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional non-exhaustive starting hint paths."},
					"options":              optionSchema,
					"host_command_outputs": hostCmdSchema,
					"models":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit configured model aliases or provider/model IDs to run."},
					"reviewer_count":       map[string]any{"type": "integer", "description": "Number of reviewer models for auto-selection (default 1)."},
					"target_families":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"caller_family":        map[string]any{"type": "string"},
					"allow_same_family":    map[string]any{"type": "boolean"},
					"reasoning_effort":     map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "xhigh", "none"}, "description": "Optional one-round reasoning_effort override (empty inherits default)."},
					"max_turns":            map[string]any{"type": "integer", "minimum": 0, "maximum": 40, "description": "Optional one-round max_turns override (0 inherits default; explicit non-zero must be in [4, 40])."},
					"wait_seconds":         map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
				},
				"required": []string{"workspace_path", "objective"},
			},
		},
		{
			"name":        "verify_status",
			"description": "Poll an active or completed verification audit by audit_id. Waits up to wait_seconds (default 25s). Defaults to detail='compact' to protect host context (returning status, verdict, severity counts, one-line blocker summaries, telemetry, and session_path); pass detail='full' for the complete report.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"audit_id":     map[string]any{"type": "string"},
					"wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
					"detail":       map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Response verbosity: 'compact' (default) or 'full'."},
				},
				"required": []string{"audit_id"},
			},
		},
		{
			"name":        "verify_reverify",
			"description": "Continue an existing audit session for adversarial re-verification after fixes, code-backed rebuttals, revised inline artifacts/options, or host command outputs.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"audit_id":             map[string]any{"type": "string"},
					"author_response":      map[string]any{"type": "string"},
					"artifact_text":        map[string]any{"type": "string"},
					"artifact_paths":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"options":              optionSchema,
					"host_command_outputs": hostCmdSchema,
					"reverify_scope":       map[string]any{"type": "string", "enum": []string{"failing_only", "all"}},
					"cold_start":           map[string]any{"type": "boolean"},
					"triage_only":          map[string]any{"type": "boolean", "description": "Pre-code plan-alignment mode (default false): align with the reviewer on disputed/large findings (retain, downgrade, withdraw, minimal_fix) BEFORE writing code. Never consumes substantive_round and never grants PASS; follow up with formal verify_reverify (triage_only=false) after edits and tests."},
					"reasoning_effort":     map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "xhigh", "none"}, "description": "Optional one-round reasoning_effort override (empty inherits default)."},
					"max_turns":            map[string]any{"type": "integer", "minimum": 0, "maximum": 40, "description": "Optional one-round max_turns override (0 inherits default; explicit non-zero must be in [4, 40])."},
					"wait_seconds":         map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
				},
				"required": []string{"audit_id"},
			},
		},
		{
			"name":        "verify_cancel",
			"description": "Cancel a running verification audit and terminate any active subprocesses cleanly.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"audit_id": map[string]any{"type": "string"},
				},
				"required": []string{"audit_id"},
			},
		},
		{
			"name":        "verify_models",
			"description": "List detected host model family, configured reviewer models, cross-family eligibility, and live Magpie gateway /v1/models reachability.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"caller_family": map[string]any{"type": "string"},
				},
			},
		},
	}
}
