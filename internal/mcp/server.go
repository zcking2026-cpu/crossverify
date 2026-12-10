package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"

	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type Server struct {
	svc     *orchestrator.Service
	version string

	mu               sync.RWMutex
	clientName       string
	writeMu          sync.Mutex
	inFlightMu       sync.Mutex
	inFlight         map[string]context.CancelFunc
	inFlightSeq      map[string]uint64
	nextCallSeq      uint64
	onBeforeToolCall func(ctx context.Context, idKey string) // package-internal test seam
}

// CallerSessionIDEnvVar is the trusted launcher-supplied environment variable
// binding an MCP stdio server instance to a host session identifier for
// container-bound objective grant enforcement.
const CallerSessionIDEnvVar = "CROSSVERIFY_CALLER_SESSION_ID"

// BindCallerSessionFromEnv binds the trusted launcher-supplied caller session ID
// from getenv(CallerSessionIDEnvVar) (defaulting to os.Getenv when getenv is nil)
// onto svc. An empty/unset value clears any caller session binding so interactive
// workspace-bound TTY grants (HostSessionID == "") remain usable while session-bound
// grants (HostSessionID != "") fail closed.
func BindCallerSessionFromEnv(svc *orchestrator.Service, getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	callerSessionID := strings.TrimSpace(getenv(CallerSessionIDEnvVar))
	if svc != nil {
		svc.SetCallerSessionID(callerSessionID)
	}
	return callerSessionID
}

// NewProductionServer binds the trusted launcher-supplied caller session ID from
// getenv(CallerSessionIDEnvVar) (defaulting to os.Getenv when getenv is nil) onto
// svc and constructs the stdio MCP Server ready to serve.
func NewProductionServer(svc *orchestrator.Service, version string, getenv func(string) string) *Server {
	BindCallerSessionFromEnv(svc, getenv)
	return NewServer(svc, version)
}

func NewServer(svc *orchestrator.Service, version string) *Server {
	if version == "" {
		version = "1.1.0"
	}
	return &Server{
		svc:         svc,
		version:     version,
		inFlight:    map[string]context.CancelFunc{},
		inFlightSeq: map[string]uint64{},
	}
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

// canonicalRPCID normalizes a JSON-RPC 2.0 request ID into a collision-free map key
// preserving JSON type distinction (e.g. number 1 -> "1", string "1" -> "\"1\"").
// Empty or null IDs return "".
func canonicalRPCID(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ""
	}
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return strconv.FormatInt(i, 10)
		}
		if u, err := strconv.ParseUint(x.String(), 10, 64); err == nil {
			return strconv.FormatUint(u, 10)
		}
		if f, err := x.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			if f == math.Trunc(f) && math.Abs(f) <= (1<<53) {
				return strconv.FormatInt(int64(f), 10)
			}
			return strconv.FormatFloat(f, 'g', -1, 64)
		}
		return x.String()
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func (s *Server) registerInFlight(idKey string, cancel context.CancelFunc) uint64 {
	if idKey == "" || cancel == nil {
		return 0
	}
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if s.inFlight == nil {
		s.inFlight = map[string]context.CancelFunc{}
	}
	if s.inFlightSeq == nil {
		s.inFlightSeq = map[string]uint64{}
	}
	s.nextCallSeq++
	seq := s.nextCallSeq
	s.inFlight[idKey] = cancel
	s.inFlightSeq[idKey] = seq
	return seq
}

func (s *Server) unregisterInFlight(idKey string, seq uint64) {
	if idKey == "" || seq == 0 {
		return
	}
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if s.inFlightSeq[idKey] == seq {
		delete(s.inFlight, idKey)
		delete(s.inFlightSeq, idKey)
	}
}

func (s *Server) cancelInFlight(idKey string) bool {
	if idKey == "" {
		return false
	}
	s.inFlightMu.Lock()
	cancel := s.inFlight[idKey]
	s.inFlightMu.Unlock()
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

func (s *Server) handleCancelled(req rpcRequest) {
	if len(bytes.TrimSpace(req.Params)) == 0 {
		return
	}
	var params struct {
		RequestID json.RawMessage `json:"requestId"`
		Reason    string          `json:"reason,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return
	}
	idKey := canonicalRPCID(params.RequestID)
	if idKey == "" {
		return
	}
	s.cancelInFlight(idKey)
}

func redactString(s string) string {
	redacted, _ := sandbox.RedactSecrets(s)
	return redacted
}

func redactJSONValue(v any) any {
	switch x := v.(type) {
	case string:
		return redactString(x)
	case []any:
		for i := range x {
			x[i] = redactJSONValue(x[i])
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[redactString(k)] = redactJSONValue(val)
		}
		return out
	default:
		return v
	}
}

func marshalAndRedactResult(result any) (string, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		pretty, merr := json.MarshalIndent(result, "", "  ")
		if merr != nil {
			return "", merr
		}
		return redactString(string(pretty)), nil
	}
	redactedVal := redactJSONValue(generic)
	pretty, err := json.MarshalIndent(redactedVal, "", "  ")
	if err != nil {
		return "", err
	}
	scrubbed := redactString(string(pretty))
	if json.Valid([]byte(scrubbed)) {
		return scrubbed, nil
	}
	return string(pretty), nil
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
					Error:   &rpcError{Code: -32700, Message: redactString("parse error: " + uerr.Error())},
				})
			} else {
				// Notifications (no ID) require no response.
				trimmedID := bytes.TrimSpace(req.ID)
				isNotification := len(trimmedID) == 0 || bytes.Equal(trimmedID, []byte("null"))
				switch req.Method {
				case "initialize":
					s.handleInitialize(w, req)
				case "notifications/initialized":
					// No-op notification
				case "notifications/cancelled":
					s.handleCancelled(req)
				case "ping":
					if !isNotification {
						_ = s.writeJSON(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
					}
				case "tools/list":
					_ = s.writeJSON(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefinitions()}})
				case "tools/call":
					reqCtx, cancel := context.WithCancel(ctx)
					idKey := canonicalRPCID(req.ID)
					seq := s.registerInFlight(idKey, cancel)
					wg.Add(1)
					go func(callCtx context.Context, callCancel context.CancelFunc, key string, callSeq uint64, r rpcRequest) {
						defer wg.Done()
						defer func() {
							s.unregisterInFlight(key, callSeq)
							callCancel()
						}()
						if s.onBeforeToolCall != nil {
							s.onBeforeToolCall(callCtx, key)
						}
						s.handleToolCall(callCtx, w, r)
					}(reqCtx, cancel, idKey, seq, req)
				default:
					if !isNotification {
						_ = s.writeJSON(w, rpcResponse{
							JSONRPC: "2.0",
							ID:      req.ID,
							Error:   &rpcError{Code: -32601, Message: redactString(fmt.Sprintf("method not found: %s", req.Method))},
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
			Error:   &rpcError{Code: -32602, Message: redactString("invalid params: " + err.Error())},
		})
		return
	}
	if len(params.Arguments) == 0 {
		params.Arguments = []byte("{}")
	}

	var (
		progressGate sync.Mutex
		toolReplied  bool
	)
	var onProgress engine.ProgressCallback
	if params.Meta.ProgressToken != nil {
		token := params.Meta.ProgressToken
		onProgress = func(snap types.ProgressSnapshot) {
			progressGate.Lock()
			defer progressGate.Unlock()
			if toolReplied || ctx.Err() != nil {
				return
			}
			p := map[string]any{
				"progressToken": token,
				"progress":      snap.Turn,
				"message":       redactString(snap.Activity),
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
		progressGate.Lock()
		toolReplied = true
		defer progressGate.Unlock()
		if err != nil {
			content := []map[string]any{{"type": "text", "text": redactString(err.Error())}}
			if tr, ok := result.(*transport.TasksResponse); ok && tr != nil && (len(tr.CommandResults) > 0 || strings.TrimSpace(tr.DiagnosisSummary) != "") {
				if diagText, merr := marshalAndRedactResult(tr); merr == nil && strings.TrimSpace(diagText) != "" {
					content = append(content, map[string]any{"type": "text", "text": diagText})
				}
			}
			_ = s.writeJSON(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": content,
				},
			})
			return
		}
		prettyText, merr := marshalAndRedactResult(result)
		if merr != nil {
			_ = s.writeJSON(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": redactString(fmt.Sprintf("marshal tool result: %v", merr))}},
				},
			})
			return
		}
		_ = s.writeJSON(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": prettyText}},
			},
		})
	}

	if err := ctx.Err(); err != nil {
		replyTool(nil, err)
		return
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
		resp, err := s.svc.CancelWithRequest(arg)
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
				if !bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
					continue
				}
				switch {
				case strings.EqualFold(key, "caller_family"):
					replyTool(nil, fmt.Errorf("invalid verify_models arguments: caller_family must be a string, not null"))
					return
				case strings.EqualFold(key, "include_providers"):
					replyTool(nil, fmt.Errorf("invalid verify_models arguments: include_providers must be a boolean, not null"))
					return
				case strings.EqualFold(key, "include_profiles"):
					replyTool(nil, fmt.Errorf("invalid verify_models arguments: include_profiles must be a boolean, not null"))
					return
				}
			}
			if err := json.Unmarshal(trimmed, &arg); err != nil {
				replyTool(nil, fmt.Errorf("invalid verify_models arguments: %w", err))
				return
			}
		}
		resp, err := s.svc.ListModelsWithRequest(ctx, arg, s.getClientName())
		replyTool(resp, err)

	case "verify_baseline":
		var arg transport.BaselineRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_baseline arguments: %w", err))
			return
		}
		resp, err := s.svc.Baseline(ctx, arg, s.getClientName(), onProgress)
		replyTool(resp, err)

	case "verify_findings":
		var arg transport.FindingsRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_findings arguments: %w", err))
			return
		}
		resp, err := s.svc.Findings(ctx, arg)
		replyTool(resp, err)

	case "verify_discuss":
		var arg transport.DiscussRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_discuss arguments: %w", err))
			return
		}
		resp, err := s.svc.Discuss(ctx, arg, onProgress)
		replyTool(resp, err)

	case "verify_decide":
		var arg transport.DecideRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_decide arguments: %w", err))
			return
		}
		resp, err := s.svc.Decide(ctx, arg)
		replyTool(resp, err)

	case "verify_tasks":
		var arg transport.TasksRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_tasks arguments: %w", err))
			return
		}
		resp, err := s.svc.Tasks(ctx, arg)
		replyTool(resp, err)

	case "verify_project":
		var arg transport.ProjectRequest
		if err := json.Unmarshal(params.Arguments, &arg); err != nil {
			replyTool(nil, fmt.Errorf("invalid verify_project arguments: %w", err))
			return
		}
		resp, err := s.svc.ProjectWithHost(ctx, arg, s.getClientName(), onProgress)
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

	alternativeEvalSchema := map[string]any{
		"type":        "object",
		"description": "Optional structured engineering trade-off evaluation for an alternative or decision (1..5 scale per dimension; 0=unset).",
		"properties": map[string]any{
			"dimensions": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"functional_completeness":    map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"user_experience":            map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"complexity":                 map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"maintainability":            map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"performance":                map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"reliability":                map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"compatibility":              map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"extensibility":              map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"implementation_cost":        map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"long_term_operational_cost": map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"correctness":                map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"simplicity":                 map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"operational_cost":           map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"implementation_effort":      map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"long_term_complexity":       map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"user_impact":                map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"migration_requirements":     map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"reversibility":              map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
					"evidence_quality":           map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
				},
			},
			"supporting_evidence":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"advantages":                       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"disadvantages":                    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"hidden_dependencies":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"long_term_consequences":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"confidence":                       map[string]any{"type": "number", "minimum": 0, "maximum": 1},
			"unresolved_uncertainties":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"existing_alternatives_considered": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"migration_plan":                   map[string]any{"type": "string"},
			"reversibility_notes":              map[string]any{"type": "string"},
			"evidence_uncertainty_summary":     map[string]any{"type": "string"},
		},
	}

	discussProposalSchema := map[string]any{
		"type":        "object",
		"description": "Structured technical proposal for verify_discuss (requires at least one of title or summary).",
		"properties": map[string]any{
			"title":           map[string]any{"type": "string", "description": "Short proposal title (optional if summary is provided)."},
			"summary":         map[string]any{"type": "string", "description": "Concise proposal summary (optional if title is provided)."},
			"approach":        map[string]any{"type": "string", "description": "Proposed technical approach."},
			"tradeoffs":       map[string]any{"type": "string", "description": "Key tradeoffs of the proposed approach."},
			"risks":           map[string]any{"type": "string", "description": "Known risks and mitigations."},
			"effort_estimate": map[string]any{"type": "string", "description": "Rough implementation effort estimate."},
			"affected_files":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Workspace-relative file paths affected by this proposal."},
			"evaluation":      alternativeEvalSchema,
		},
	}

	return []map[string]any{
		{
			"name":        "verify_start",
			"description": "Start a multi-model software engineering analysis and review session across independent model families (code_delivery, design_or_plan, general_artifact, or blind option_selection), evaluating functional completeness, architecture, code/test quality, maintainability, and proportional security. Waits up to wait_seconds (default 25s) and returns either the final report or status='running' + audit_id for polling via verify_status.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_path":          map[string]any{"type": "string", "description": "Absolute path to the repository/workspace root."},
					"objective":               map[string]any{"type": "string", "description": "Neutral 1-3 sentence statement of what is being verified (never reveal host preference in option_selection)."},
					"audit_type":              map[string]any{"type": "string", "enum": []string{"code_delivery", "design_or_plan", "general_artifact", "option_selection"}},
					"delivery_mode":           map[string]any{"type": "string", "enum": []string{"pre_commit", "committed"}, "description": "For code_delivery: 'pre_commit' (default; audits committed + staged + working tree and exempts post-review git commit/push/PR/merge steps) or 'committed' (audits committed branch history)."},
					"artifact_paths":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Workspace-relative paths of design docs/plans/artifacts under review."},
					"artifact_text":           map[string]any{"type": "string", "description": "Inline artifact text when not yet saved to disk."},
					"plan_path":               map[string]any{"type": "string", "description": "Workspace-relative path to plan/spec for code_delivery compliance check."},
					"plan_text":               map[string]any{"type": "string", "description": "Inline plan or acceptance criteria for code_delivery."},
					"diff_base":               map[string]any{"type": "string", "description": "Git base ref or 'uncommitted'/'staged' for code_delivery."},
					"focus_paths":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional non-exhaustive starting hint paths."},
					"options":                 optionSchema,
					"host_command_outputs":    hostCmdSchema,
					"models":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit configured model aliases or provider/model IDs to run."},
					"reviewer_count":          map[string]any{"type": "integer", "description": "Number of reviewer models for auto-selection (default 1)."},
					"target_families":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"caller_family":           map[string]any{"type": "string"},
					"allow_same_family":       map[string]any{"type": "boolean"},
					"reasoning_effort":        map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "xhigh", "none"}, "description": "Optional one-round reasoning_effort override (empty inherits default)."},
					"max_turns":               map[string]any{"type": "integer", "minimum": 0, "maximum": 40, "description": "Optional one-round max_turns override (0 inherits default; explicit non-zero must be in [4, 40])."},
					"wait_seconds":            map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
					"detail":                  map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Optional response verbosity: 'full' (default) or 'compact'."},
					"roles":                   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional reviewer role IDs to assign across reviewers."},
					"baseline_id":             map[string]any{"type": "string", "description": "Optional baseline identifier for incremental review comparison."},
					"cost_budget_usd":         map[string]any{"type": "number", "minimum": 0, "description": "Optional non-negative USD cost budget cap for this audit."},
					"task_type":               map[string]any{"type": "string", "enum": []string{"BUG_FIX", "FEATURE_IMPLEMENTATION", "FEATURE_EXTENSION", "REQUIREMENT_ANALYSIS", "ARCHITECTURE_REVIEW", "REFACTORING", "PERFORMANCE_OPTIMIZATION", "CODE_MAINTENANCE", "TEST_IMPROVEMENT", "DOCUMENTATION", "TECHNICAL_RESEARCH", "PRODUCT_IMPROVEMENT"}, "description": "Optional engineering task classification driving deterministic advisory workflow planning."},
					"workflow_depth":          map[string]any{"type": "string", "enum": []string{"fast", "standard", "deep"}, "description": "Optional workflow thoroughness budget: 'fast', 'standard', or 'deep'."},
					"include_discovery":       map[string]any{"type": "boolean", "description": "Optional override to enable or disable static multi-perspective feature discovery."},
					"include_impact_analysis": map[string]any{"type": "boolean", "description": "Optional override to enable or disable static 9-dimension system impact analysis."},
					"autonomy_mode":           map[string]any{"type": "string", "enum": []string{"advisory", "collaborative", "autonomous"}, "description": "Optional requested autonomy mode (tighten-only relative to operator config; Phase 2 performs zero workspace writes)."},
					"use_knowledge_graph":     map[string]any{"type": "boolean", "description": "Optional flag enabling static ($0) deny-filtered Project Knowledge Graph context injection."},
					"idempotency_key":         map[string]any{"type": "string", "description": "Optional idempotency key for safe start retries."},
				},
				"required": []string{"workspace_path", "objective"},
			},
		},
		{
			"name":        "verify_status",
			"description": "Inspect or poll an active or completed multi-model engineering review session by audit_id. Waits up to wait_seconds (default 25s). Defaults to detail='compact' to protect host context (returning status, verdict, severity counts, prioritized issue summaries, telemetry, and session_path); pass detail='full' for the complete analysis report.",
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
			"description": "Continue an existing engineering review session to re-evaluate updated code, architecture/plan revisions, code-backed technical clarifications, triage alignment (triage_only=true), or fresh host command outputs.",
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
					"detail":               map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Optional response verbosity: 'full' (default) or 'compact'."},
					"cost_budget_usd":      map[string]any{"type": "number", "minimum": 0, "description": "Optional non-negative USD cost budget cap for this audit."},
					"idempotency_key":      map[string]any{"type": "string", "description": "Optional idempotency key for safe reverify retries."},
				},
				"required": []string{"audit_id"},
			},
		},
		{
			"name":        "verify_cancel",
			"description": "Cancel an active multi-model engineering review session (or a specific attempt_id) and cleanly terminate any running analysis subprocesses.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"audit_id":        map[string]any{"type": "string"},
					"attempt_id":      map[string]any{"type": "string", "description": "Optional target attempt_id to scope cancellation strictly to that attempt."},
					"idempotency_key": map[string]any{"type": "string", "description": "Optional idempotency key for safe attempt-scoped cancel retries."},
				},
				"required": []string{"audit_id"},
			},
		},
		{
			"name":        "verify_models",
			"description": "List the detected host model family, configured cross-family engineering reviewer models, eligibility, and live provider/gateway reachability (with optional provider health and model profile metadata).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"caller_family":     map[string]any{"type": "string"},
					"include_providers": map[string]any{"type": "boolean", "description": "When true, include per-provider health and discovery status in the response."},
					"include_profiles":  map[string]any{"type": "boolean", "description": "When true, include configured model profile metadata when available."},
				},
			},
		},
		{
			"name":        "verify_baseline",
			"description": "Create, retrieve, or compare an independent pre-rationale functional requirements baseline (actions: create, get, compare) to capture explicit, implied, optional, and unclear requirements before planning or coding and detect functional coverage gaps afterward.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":            map[string]any{"type": "string", "enum": []string{"create", "get", "compare"}, "description": "Baseline lifecycle action to execute."},
					"workspace_path":    map[string]any{"type": "string", "description": "Absolute path to the repository/workspace root (for standalone create or workspace-scoped operations without audit_id)."},
					"audit_id":          map[string]any{"type": "string", "description": "Optional target audit identifier to associate with or compare against."},
					"baseline_id":       map[string]any{"type": "string", "description": "Baseline identifier for get or compare actions."},
					"requirements_text": map[string]any{"type": "string", "description": "Inline requirements specification text for action='create'."},
					"requirements_path": map[string]any{"type": "string", "description": "Workspace-relative path to requirements/spec document for action='create'."},
					"models":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit configured model aliases or provider/model IDs for independent baseline extraction."},
					"caller_family":     map[string]any{"type": "string", "description": "Optional host model family override for cross-family selection."},
					"allow_same_family": map[string]any{"type": "boolean", "description": "Allow same-family reviewer model when explicitly authorized."},
					"cost_budget_usd":   map[string]any{"type": "number", "minimum": 0, "description": "Optional non-negative USD cost budget cap for baseline creation."},
					"detail":            map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Response verbosity: 'full' (default) or 'compact'."},
					"idempotency_key":   map[string]any{"type": "string", "description": "Optional idempotency key for safe retries of mutating baseline actions."},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "verify_findings",
			"description": "Inspect, filter, server-validate, and deterministically replay canonical engineering analysis findings, requirement mappings, and evidence references across functional, architectural, quality, and security dimensions (actions: list, get, validate, replay).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":            map[string]any{"type": "string", "enum": []string{"list", "get", "validate", "replay"}, "description": "Findings query, validation, or audit replay action to execute."},
					"audit_id":          map[string]any{"type": "string", "description": "Target audit identifier."},
					"finding_id":        map[string]any{"type": "string", "description": "Canonical or unambiguous finding ID for action='get'."},
					"finding_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional subset of canonical or unambiguous finding IDs to validate."},
					"severity":          map[string]any{"type": "string", "description": "Optional severity filter for action='list' (e.g., CRITICAL, HIGH, MEDIUM, LOW)."},
					"category":          map[string]any{"type": "string", "description": "Optional structured finding category filter for action='list'."},
					"requirement_class": map[string]any{"type": "string", "description": "Optional requirement class filter for action='list' (EXPLICIT, IMPLIED, OPTIONAL, NEEDS_CLARIFICATION)."},
					"validation_state":  map[string]any{"type": "string", "description": "Optional validation state filter for action='list' (PENDING, CONFIRMED, REJECTED, PARTIALLY_CONFIRMED, UNKNOWN)."},
					"verify_commands":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional trusted project verify_command IDs to execute during server-observed action='validate'."},
					"finding_checks": map[string]any{
						"type":        "array",
						"description": "Optional finding-bound claim-specific visible-content predicates or trusted command expectations required to promote specific findings to CONFIRMED.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"finding_id":          map[string]any{"type": "string", "description": "Canonical or unambiguous finding ID bound to this check."},
								"expected_substring":  map[string]any{"type": "string", "description": "Exact literal substring that must appear in the inspected visible file span."},
								"forbidden_substring": map[string]any{"type": "string", "description": "Exact literal substring that must be absent from the inspected visible file span."},
								"command_id":          map[string]any{"type": "string", "description": "Trusted project verify_command ID executed specifically for this finding."},
								"expected_exit_code":  map[string]any{"type": "integer", "description": "Exact expected exit code from command_id."},
								"expect_nonzero_exit": map[string]any{"type": "boolean", "description": "When true, any non-zero exit code from command_id satisfies exit expectation."},
								"expected_output":     map[string]any{"type": "string", "description": "Exact literal substring required in command_id output."},
							},
							"required": []string{"finding_id"},
						},
					},
					"detail":          map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Response verbosity: 'full' (default) or 'compact'."},
					"idempotency_key": map[string]any{"type": "string", "description": "Optional idempotency key for safe retries of action='validate'."},
				},
				"required": []string{"action", "audit_id"},
			},
		},
		{
			"name":        "verify_discuss",
			"description": "Facilitate bounded multi-round multi-model technical collaboration and design trade-off discussion over findings and competing engineering proposals (actions: start, respond, rebut, history, summarize, park).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":           map[string]any{"type": "string", "enum": []string{"start", "respond", "rebut", "history", "summarize", "park"}, "description": "Discussion lifecycle action to execute."},
					"audit_id":         map[string]any{"type": "string", "description": "Target audit identifier."},
					"thread_id":        map[string]any{"type": "string", "description": "Discussion thread identifier (required for respond, rebut, summarize, park; optional filter for history)."},
					"topic":            map[string]any{"type": "string", "description": "Discussion topic when starting a thread."},
					"finding_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Canonical or unambiguous finding IDs to discuss."},
					"message":          map[string]any{"type": "string", "description": "Primary agent argument, response, or challenge text."},
					"stance":           map[string]any{"type": "string", "enum": []string{"CLAIM", "CHALLENGE", "DEFEND", "REVISE", "WITHDRAW", "PROPOSE", "COUNTER", "VERIFY", "SUMMARIZE", "PARK"}, "description": "Structured technical stance for the submitted message."},
					"proposal":         discussProposalSchema,
					"target_reviewers": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional subset of configured reviewer aliases to involve or request rebuttal from."},
					"verify_commands":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional trusted project verify_command IDs to execute during tie-breaking verification."},
					"reason":           map[string]any{"type": "string", "description": "Reason when parking a thread as UNRESOLVED."},
					"detail":           map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Response verbosity: 'full' (default) or 'compact'."},
					"idempotency_key":  map[string]any{"type": "string", "description": "Optional idempotency key for safe retries of mutating discussion actions."},
				},
				"required": []string{"action", "audit_id"},
			},
		},
		{
			"name":        "verify_decide",
			"description": "Record, list, or retrieve immutable, digest-bound engineering decision records (rationale, accepted risks, rejected alternatives) over findings and technical proposals for durable decision traceability (actions: record, list, get). Strictly advisory and never bypasses Git/Gate delivery authorization.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":                          map[string]any{"type": "string", "enum": []string{"record", "list", "get"}, "description": "Decision ledger action to execute."},
					"audit_id":                        map[string]any{"type": "string", "description": "Target audit identifier."},
					"decision_id":                     map[string]any{"type": "string", "description": "Decision record identifier (required for action='get')."},
					"thread_id":                       map[string]any{"type": "string", "description": "Optional discussion thread identifier being resolved by this decision."},
					"finding_ids":                     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Canonical or unambiguous finding IDs covered by this decision."},
					"proposal_ids":                    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Proposal identifiers accepted or evaluated by this decision."},
					"proposal_dispositions":           map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "enum": []string{"ACCEPTED", "REJECTED", "SUPERSEDED", "PROPOSED", "COUNTERED"}}, "description": "Explicit per-proposal status map (required to synchronize individual proposal statuses on PARTIAL_ACCEPT)."},
					"outcome":                         map[string]any{"type": "string", "enum": []string{"ACCEPT", "PARTIAL_ACCEPT", "REJECT", "DEFER", "NEEDS_MORE_EVIDENCE"}, "description": "Structured engineering decision outcome (required for action='record')."},
					"rationale":                       map[string]any{"type": "string", "description": "Explicit technical rationale justifying the decision outcome."},
					"accepted_risks":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Known residual risks explicitly accepted by this decision."},
					"accepted_recommendations":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional accepted recommendations recorded by this decision for downstream memory and task tracking."},
					"accepted_recommendation_reasons": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Optional map of accepted recommendation ID/key to explicit acceptance rationale persisted in the digest-verified decision record."},
					"rejected_alternatives":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Alternative designs or fixes considered and rejected."},
					"rejected_alternative_reasons":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Optional map from rejected alternative label to concise rejection reason."},
					"evaluation":                      alternativeEvalSchema,
					"supersedes_decision_id":          map[string]any{"type": "string", "description": "Optional prior decision_id superseded by this append-only decision record."},
					"author":                          map[string]any{"type": "string", "description": "Optional decision author label (defaults to primary)."},
					"detail":                          map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Response verbosity: 'full' (default) or 'compact'."},
					"idempotency_key":                 map[string]any{"type": "string", "description": "Optional idempotency key for safe retries of action='record'."},
				},
				"required": []string{"action", "audit_id"},
			},
		},
		{
			"name":        "verify_tasks",
			"description": "Create, track, plan, execute, pause, resume, cancel, rollback, and server-verify engineering improvement tasks derived from accepted findings and decisions with optimistic revision concurrency, DAG dependencies, live workspace drift detection, 3 separated verification milestones (CodeModified, TestsPassed/TestsStatus, IndependentReviewPassed), and workflow_coordination (ready_task_ids, blocked_tasks, re_review_plan_text) (actions: create, list, get, update, verify, plan, execute, pause, resume, cancel, rollback). Metadata-only host pause/resume/cancel work even when autonomy.allow_writes=false; staged workspace write execution requires operator global autonomy.allow_writes=true. In collaborative mode ordinary scoped edits proceed via isolated staging and confined local tests while consequential operations (deletes, migrations, major architecture changes, deploy/publish configs, or scope expansion) pause for patch-bound out-of-band CLI confirmation (crossverify tasks approve|confirm; set autonomy.require_task_approval=true to also require per-task pre-approval). MCP cannot approve tasks, escalate autonomy, or mint Git delivery authorization.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":                       map[string]any{"type": "string", "enum": []string{"create", "list", "get", "update", "verify", "plan", "execute", "pause", "resume", "cancel", "rollback"}, "description": "Improvement task lifecycle or execution action to execute."},
					"audit_id":                     map[string]any{"type": "string", "description": "Target audit identifier."},
					"task_id":                      map[string]any{"type": "string", "description": "Improvement task identifier (required for get, update, verify, plan, execute, pause, resume, cancel, rollback)."},
					"expected_revision":            map[string]any{"type": "integer", "minimum": 1, "description": "Required positive (>= 1) expected task revision for optimistic CAS concurrency checks on update, verify, plan, execute, pause, and cancel (optional CAS guard on resume and rollback)."},
					"title":                        map[string]any{"type": "string", "description": "Short improvement task title (required for action='create')."},
					"description":                  map[string]any{"type": "string", "description": "Detailed task scope and acceptance notes."},
					"decision_id":                  map[string]any{"type": "string", "description": "Optional originating decision_id for traceability."},
					"finding_ids":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Canonical or unambiguous finding IDs addressed by this task."},
					"depends_on_task_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional upstream task_ids that must be satisfied before this task (acyclic DAG)."},
					"affected_files":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Workspace-relative file paths expected to be modified and monitored for drift."},
					"accepted_solution_keys":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional creation-only (action='create') accepted solution or recommendation keys tracked by this improvement task; requires a linked decision_id (validated against that decision's accepted_recommendations or auto-inferred when singular) and is ignored on action='update'."},
					"source_opportunity_id":        map[string]any{"type": "string", "description": "Optional creation-only originating discovery/improvement opportunity ID for end-to-end traceability."},
					"objective_grant_id":           map[string]any{"type": "string", "description": "Optional trusted container-bound objective grant ID authorizing ordinary scoped task execution under an approved user objective."},
					"recommendation_bucket":        map[string]any{"type": "string", "enum": []string{"mandatory_correction", "valuable_improvement", "product_opportunity", "speculative_idea"}, "description": "Optional creation-only canonical recommendation bucket classifying this improvement task."},
					"optional_product_opportunity": map[string]any{"type": "boolean", "description": "Optional creation-only classification signal marking this task as an optional product opportunity (server-derived optional lineage also enforces this automatically; execution still requires separate out-of-band operator TTY opt-in via `crossverify tasks approve --opt-in-optional`)."},
					"verification_mode":            map[string]any{"type": "string", "enum": []string{"server_command_and_review", "independent_review_only"}, "description": "Server-verification mode governing whether trusted commands are executed alongside independent re-review."},
					"verify_command_ids":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Trusted project verify_command IDs executed in isolated materialized workspace during action='verify' or task execution."},
					"status":                       map[string]any{"type": "string", "enum": []string{"OPEN", "IN_PROGRESS", "IMPLEMENTED", "RE_REVIEW_PENDING", "VERIFIED", "REGRESSED", "DEFERRED"}, "description": "Target improvement task status for action='update' (VERIFIED and REGRESSED are server-owned via action='verify')."},
					"reason":                       map[string]any{"type": "string", "description": "Optional transition or execution rationale recorded in immutable task history."},
					"re_review_audit_id":           map[string]any{"type": "string", "description": "Independent PASS re-review audit_id proving fix verification for action='verify'."},
					"re_review_round":              map[string]any{"type": "integer", "minimum": 0, "description": "Optional specific round number in re_review_audit_id for action='verify'."},
					"detail":                       map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Response verbosity: 'full' (default) or 'compact'."},
					"idempotency_key":              map[string]any{"type": "string", "description": "Optional idempotency key for safe retries of mutating task lifecycle and execution actions."},
					"edits": map[string]any{
						"type":        "array",
						"description": "Structured workspace-relative file edit operations (create, modify, delete) for action='plan' or action='execute'.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"path":                 map[string]any{"type": "string", "description": "Workspace-relative file path to create, modify, or delete."},
								"action":               map[string]any{"type": "string", "enum": []string{"create", "modify", "delete"}, "description": "File edit operation kind."},
								"content":              map[string]any{"type": "string", "description": "Full file content for action='create' or action='modify'."},
								"expected_base_sha256": map[string]any{"type": "string", "description": "Optional expected pre-edit SHA-256 hex digest for optimistic concurrency."},
							},
							"required": []string{"path", "action"},
						},
					},
					"attempt_id":               map[string]any{"type": "string", "description": "Optional execution attempt identifier for action='pause', action='resume', or action='rollback'."},
					"reconcile":                map[string]any{"type": "boolean", "description": "When true on action='rollback', reconcile an interrupted promotion state."},
					"max_diagnosis_iterations": map[string]any{"type": "integer", "minimum": 0, "description": "Optional cap on bounded diagnosis iterations during task execution (0 inherits operator default)."},
					"autonomy_mode":            map[string]any{"type": "string", "enum": []string{"advisory", "collaborative", "autonomous"}, "description": "Optional requested autonomy mode (tighten-only relative to operator config; MCP cannot escalate operator autonomy ceiling)."},
				},
				"required": []string{"action", "audit_id"},
			},
		},
		{
			"name":        "verify_project",
			"description": "Read-only workspace Project Knowledge Graph, epistemically stratified Deep Understanding, 10-perspective Feature Discovery with 4-bucket / 7-factor opportunity ranking, 9-dimension System Impact Analysis, Continuous Improvement Scan (with opt-in Deep Improvement Mode via deep_mode=true), 7 structured Graph Queries, and strictly observational local review & workflow status queries (actions: sync, invalidate, query, understand, discover, impact, improve, review, workflow_status). Model reasoning on understand/discover/impact follows the operator-controlled default: fresh Collaborative/Autonomous `crossverify init` enables defaults.adaptive_project_reasoning=true with a $0.25 per-request budget (defaults.project_reasoning_budget_usd), while legacy configs omitting it and read-only mode remain $0 static-first. Callers can explicitly force zero-call $0 static-only execution via disable_model=true, use_model=false, or adaptive_reasoning=false (adaptive_reasoning=false takes precedence over use_model=true and returns static_only with disabled_by_caller). When configured, both the operator per-request ceiling (defaults.project_reasoning_budget_usd) and caller durable workspace ceiling (cost_budget_usd) apply atomically. Actions sync/invalidate/query are strictly static-only ($0); actions review and workflow_status are strictly observational read-only queries ($0, zero workspace/sessionsDir writes, zero model calls); action='improve' defaults to $0 static read-only with in-memory auto-sync (never writes persistent graph state) while supporting opt-in deep_mode=true or use_model=true (respecting disable_model/adaptive_reasoning=false) without modifying workspace files or KG. Strictly advisory (INV-1) and never modifies workspace files or Git/Gate PassBindings.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":                  map[string]any{"type": "string", "enum": []string{"sync", "invalidate", "query", "understand", "discover", "impact", "improve", "review", "workflow_status"}, "description": "Project intelligence action to execute (sync/invalidate/query are strictly static-only $0; review and workflow_status are strictly observational read-only queries with zero writes and zero model calls; improve defaults to $0 static read-only with in-memory auto-sync and supports opt-in deep_mode/use_model without modifying workspace files or KG)."},
					"workspace_path":          map[string]any{"type": "string", "description": "Absolute path to the target repository/workspace root."},
					"verify_content":          map[string]any{"type": "boolean", "description": "When true (default), verify file content digests during sync to detect same-mtime edits."},
					"force_full":              map[string]any{"type": "boolean", "description": "When true, bypass incremental cache and perform a full workspace graph sync."},
					"max_files":               map[string]any{"type": "integer", "minimum": 0, "description": "Optional maximum workspace files to index (0 uses default 2000; max 20000)."},
					"paths":                   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional workspace-relative paths to invalidate for action='invalidate' (empty invalidates full graph while preserving cost ledger)."},
					"query_kind":              map[string]any{"type": "string", "enum": []string{"modules_for_feature", "features_depending_on_module", "blast_radius", "decisions_for_scope", "prior_findings_for_scope", "tests_covering_scope", "open_tasks_for_scope"}, "description": "Structured graph query kind (required for action='query')."},
					"target":                  map[string]any{"type": "string", "description": "Target feature, module, or path for action='query'."},
					"target_paths":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Workspace-relative target paths for action='query' (e.g. blast_radius) or action='impact'."},
					"focus_paths":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional workspace-relative paths to scope understand, discover, or improve analysis; on impact, target_paths and proposed_change select impact targets while focus_paths gates invalid/empty scope and informs adaptive planning (omitted/null scans the workspace; explicit empty [] or all-invalid/denied entries fail closed without broadening or model calls)."},
					"proposed_change":         map[string]any{"type": "string", "description": "Natural-language description of a proposed change for action='impact'."},
					"perspectives":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional subset of discovery perspectives for action='discover' (functional_completeness, user_experience, product_opportunities, architecture, code_quality, reliability, performance, extensibility, maintainability, compatibility)."},
					"include_evolution_risks": map[string]any{"type": "boolean", "description": "Optional toggle for long-term architectural evolution risks in action='discover'."},
					"max_opportunities":       map[string]any{"type": "integer", "minimum": 0, "description": "Optional cap on returned discovery opportunities (0 adapts from task_type or uses default 20; max 100)."},
					"max_depth":               map[string]any{"type": "integer", "minimum": 0, "description": "Optional graph traversal depth cap for blast_radius/impact queries (0 adapts from task_type or uses default 3; max 10)."},
					"auto_sync":               map[string]any{"type": "boolean", "description": "When true (default), automatically sync an absent or policy-drifted knowledge graph before understand/discover/impact (persisted) or improve (strictly in-memory only, never writes persistent graph state)."},
					"task_type":               map[string]any{"type": "string", "enum": []string{"BUG_FIX", "FEATURE_IMPLEMENTATION", "FEATURE_EXTENSION", "REQUIREMENT_ANALYSIS", "ARCHITECTURE_REVIEW", "REFACTORING", "PERFORMANCE_OPTIMIZATION", "CODE_MAINTENANCE", "TEST_IMPROVEMENT", "DOCUMENTATION", "TECHNICAL_RESEARCH", "PRODUCT_IMPROVEMENT"}, "description": "Optional engineering task type adapting understanding/discovery scope, impact depth, and model reasoning depth to task complexity."},
					"objective":               map[string]any{"type": "string", "description": "Optional short engineering objective used to classify task complexity and focus understand/discover/impact/improve reasoning."},
					"use_model":               map[string]any{"type": "boolean", "description": "Optional explicit tool-free model synthesis opt-in/opt-out for understand/discover/impact/improve (rejected when true on strictly static-only sync/invalidate/query). On understand/discover/impact, omitting use_model inherits the operator default (adaptive enabled on fresh Collaborative/Autonomous init; $0 static-first on legacy/read-only configs); on improve, omitting use_model keeps $0 static read-only unless deep_mode=true or adaptive_reasoning=true is passed. Passing explicit use_model=false forces $0 static_only (disabled_by_caller); explicit adaptive_reasoning=false takes precedence over use_model=true and also returns static_only with disabled_by_caller."},
					"deep_mode":               map[string]any{"type": "boolean", "description": "Optional opt-in Deep Improvement Mode for action='improve' (default false keeps improve $0 static read-only unless operator defaults.deep_improve_default=true; explicit deep_mode=false overrides defaults.deep_improve_default=true; when true runs budgeted primary + independent cross-family analysis, bounded discussion, and deterministic pre-merge adjudication without modifying workspace files or KG)."},
					"disable_model":           map[string]any{"type": "boolean", "description": "Optional hard zero-call opt-out forcing deterministic $0 static-only execution (disabled_by_caller) even when adaptive_reasoning or operator defaults.adaptive_project_reasoning=true are enabled (cannot be combined with use_model=true or deep_mode=true)."},
					"adaptive_reasoning":      map[string]any{"type": "boolean", "description": "Optional tri-state task-aware adaptive reasoning override for understand/discover/impact/improve (rejected when true on strictly static-only sync/invalidate/query). When omitted on understand/discover/impact, inherits operator defaults.adaptive_project_reasoning (true with $0.25 per-request defaults.project_reasoning_budget_usd on fresh Collaborative/Autonomous `crossverify init`; false/$0 static-first on legacy configs omitting it and read-only mode); on improve, omitting it keeps $0 static read-only unless deep_mode=true or use_model=true. When true, scales static vs single-model vs cross-family multi-model + rebuttal by task_type/objective and gracefully degrades to static-only if providers are unavailable. When false, explicitly opts out of all model calls (taking precedence even over use_model=true) and returns static_only with disabled_by_caller."},
					"max_model_calls":         map[string]any{"type": "integer", "minimum": 0, "maximum": 16, "description": "Optional request-wide ceiling on outbound provider send attempts across concurrent workers, retries, failover, repair turns, and rebuttals (0 uses depth default; rejected when >0 on strictly static-only sync/invalidate/query)."},
					"models":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit configured model aliases or provider/model IDs when model reasoning is enabled."},
					"caller_family":           map[string]any{"type": "string", "description": "Optional caller model family for cross-family model selection when model reasoning is enabled."},
					"reasoning_depth":         map[string]any{"type": "string", "enum": []string{"fast", "standard", "deep"}, "description": "Optional reasoning depth override (when unset, adapts from task_type/objective; deep enables independent multi-model analysis and bounded evidence-based rebuttal when multiple cross-family models are configured)."},
					"cost_budget_usd":         map[string]any{"type": "number", "minimum": 0, "description": "Optional non-negative caller durable workspace USD cost ceiling tracked across model-enabled understand/discover/impact/improve runs. Distinct from the operator's per-request ceiling (defaults.project_reasoning_budget_usd, $0.25 on fresh Collaborative/Autonomous init); when both are configured, both ceilings apply atomically."},
					"detail":                  map[string]any{"type": "string", "enum": []string{"compact", "full"}, "description": "Optional response verbosity: 'full' (default, untruncated) or 'compact'. Compact mode bounds business_workflows lists (<=10 entities, <=15 global transitions, <=8 workflows, <=6 steps and <=6 local transitions per workflow, <=10 gaps), retains concise evidence_refs/recommended_solution, cost_ledger.entries, graph_summary.deny_policy_digest, and model_reasoning.novelty_key, and appends a truncation warning pointing to detail='full' whenever business_workflows data is truncated."},
				},
				"required": []string{"action", "workspace_path"},
			},
		},
	}
}
