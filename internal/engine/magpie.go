package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

type httpStatusError struct {
	StatusCode int
	Body       string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("magpie gateway HTTP %d: %s", e.StatusCode, e.Body)
}

func isFailoverEligible(err error) bool {
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.StatusCode == http.StatusTooManyRequests ||
			se.StatusCode == http.StatusForbidden ||
			se.StatusCode >= 500
	}
	return false
}

type MagpieAPIEngine struct {
	cfg           config.MagpieConfig
	client        *http.Client
	promptBuilder *prompts.Builder
}

func NewMagpieAPIEngine(cfg config.MagpieConfig, promptBuilder *prompts.Builder) *MagpieAPIEngine {
	timeout := cfg.RequestTimeoutSeconds
	if timeout <= 0 {
		timeout = 180
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder("")
	}
	return &MagpieAPIEngine{
		cfg: cfg,
		client: &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
		},
		promptBuilder: promptBuilder,
	}
}

func (m *MagpieAPIEngine) Kind() string {
	return "magpie-api"
}

func (m *MagpieAPIEngine) Health(ctx context.Context) EngineHealth {
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	url := strings.TrimRight(m.cfg.BaseURL, "/") + "/models"
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, url, nil)
	if err != nil {
		return EngineHealth{Reachable: false, Error: err.Error()}
	}
	if m.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+m.cfg.APIKey)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return EngineHealth{Reachable: false, Error: fmt.Sprintf("cannot reach magpie gateway at %s: %v", m.cfg.BaseURL, err)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode >= 400 {
		return EngineHealth{Reachable: false, Error: fmt.Sprintf("HTTP %d from %s: %s", resp.StatusCode, url, strings.TrimSpace(string(body)))}
	}
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return EngineHealth{Reachable: true, Error: fmt.Sprintf("parsed /models warning: %v", err)}
	}
	models := make([]string, 0, len(parsed.Data))
	for _, d := range parsed.Data {
		if d.ID != "" {
			models = append(models, d.ID)
		}
	}
	return EngineHealth{Reachable: true, AvailableModels: models}
}

func (m *MagpieAPIEngine) RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) {
	candidates := []types.ModelConfig{req.Target}
	if req.AllowFailover {
		candidates = append(candidates, req.FallbackTargets...)
	}

	var lastErr error
	for idx, cand := range candidates {
		attemptReq := req
		attemptReq.Target = cand
		if idx > 0 {
			// Cold restart whenever failover switches to a different candidate model/dialect.
			attemptReq.ColdStart = true
			attemptReq.PriorTranscript = nil
			attemptReq.PriorDialect = ""
		}
		out, err := m.runSingleCandidate(ctx, attemptReq, onProgress)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !req.AllowFailover || !isFailoverEligible(err) {
			return RoundOutcome{}, err
		}
		if onProgress != nil {
			onProgress(types.ProgressSnapshot{
				AuditID:    req.AuditID,
				Status:     types.JobRunning,
				Round:      req.SubstantiveRound,
				ModelAlias: cand.Alias,
				Activity:   fmt.Sprintf("model %s failed (%v); failing over cold to next candidate", cand.Alias, err),
				UpdatedAt:  time.Now().UTC(),
			})
		}
	}
	return RoundOutcome{}, lastErr
}

type toolSpec struct {
	Name        string
	Description string
	Parameters  map[string]any
}

func reviewerTools(allowVerifyCmd bool) []toolSpec {
	tools := []toolSpec{
		{
			Name:        "read_file",
			Description: "Read a text file inside the workspace with line numbers (max 250 lines / 32KB per call).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "Workspace-relative file path"},
					"start_line": map[string]any{"type": "integer", "description": "1-based start line"},
					"end_line":   map[string]any{"type": "integer", "description": "1-based end line"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "list_dir",
			Description: "List files and directories inside the workspace (excluding .git, node_modules, vendor).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string"},
					"max_depth": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "glob_files",
			Description: "Find workspace files matching a glob pattern (e.g. '**/*.go').",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern": map[string]any{"type": "string"},
				},
				"required": []string{"pattern"},
			},
		},
		{
			Name:        "grep_search",
			Description: "Search text/regex across workspace files.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":     map[string]any{"type": "string"},
					"path":        map[string]any{"type": "string"},
					"glob":        map[string]any{"type": "string"},
					"max_matches": map[string]any{"type": "integer"},
				},
				"required": []string{"pattern"},
			},
		},
		{
			Name:        "git_status",
			Description: "Inspect read-only git working tree status.",
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "git_diff",
			Description: "Inspect read-only git diff against a base ref or uncommitted changes.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"base":  map[string]any{"type": "string"},
					"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "git_log",
			Description: "Inspect recent git commit log entries.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer"},
					"path":  map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "git_show",
			Description: "Show a file or commit at a git revision.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rev":  map[string]any{"type": "string"},
					"path": map[string]any{"type": "string"},
				},
			},
		},
	}
	if allowVerifyCmd {
		tools = append(tools, toolSpec{
			Name:        "run_verify_command",
			Description: "Execute a pre-trusted allowlisted verification command by its named command_id.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command_id": map[string]any{"type": "string"},
				},
				"required": []string{"command_id"},
			},
		})
	}
	return tools
}

type openAIMsg struct {
	Role       string           `json:"role"`
	Content    any              `json:"content,omitempty"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

type openAIToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type anthropicMsg struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

// appendAnthropicUserText appends a user text instruction without creating two consecutive
// role="user" messages (which Anthropic's /v1/messages rejects with HTTP 400).
func appendAnthropicUserText(msgs []anthropicMsg, text string) []anthropicMsg {
	if len(msgs) > 0 && msgs[len(msgs)-1].Role == "user" {
		last := &msgs[len(msgs)-1]
		block := map[string]any{"type": "text", "text": text}
		switch c := last.Content.(type) {
		case string:
			last.Content = []map[string]any{{"type": "text", "text": c}, block}
		case []map[string]any:
			last.Content = append(c, block)
		case []any:
			last.Content = append(c, block)
		default:
			last.Content = []map[string]any{block}
		}
		return msgs
	}
	return append(msgs, anthropicMsg{Role: "user", Content: text})
}

func (m *MagpieAPIEngine) runSingleCandidate(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) {
	dialect := req.Target.APIFormat
	if dialect == "" {
		dialect = "openai_chat"
	}
	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = 20
	}

	allowCmd := req.Sandbox != nil && len(req.Sandbox.TrustedCommandIDs()) > 0
	tools := reviewerTools(allowCmd)

	var oaiMsgs []openAIMsg
	var anthMsgs []anthropicMsg

	canResume := !req.ColdStart && len(req.PriorTranscript) > 0 && req.PriorDialect == dialect
	if dialect == "anthropic_messages" {
		if canResume {
			_ = json.Unmarshal(req.PriorTranscript, &anthMsgs)
		}
		anthMsgs = appendAnthropicUserText(anthMsgs, req.UserPrompt)
	} else {
		if canResume {
			_ = json.Unmarshal(req.PriorTranscript, &oaiMsgs)
		}
		if len(oaiMsgs) == 0 {
			oaiMsgs = append(oaiMsgs, openAIMsg{Role: "system", Content: req.SystemPrompt})
		}
		oaiMsgs = append(oaiMsgs, openAIMsg{Role: "user", Content: req.UserPrompt})
	}

	var toolCalls []types.ToolCallRecord
	var inspectedPaths []string
	var executedCmds []types.ExecutedCommandResult
	malformedRetries := 0
	parseRetries := 0
	rule1Retried := false
	wrapUpInjected := false

	emit := func(turn int, activity string) {
		if onProgress != nil {
			onProgress(types.ProgressSnapshot{
				AuditID:    req.AuditID,
				Status:     types.JobRunning,
				Round:      req.SubstantiveRound,
				ModelAlias: req.Target.Alias,
				Turn:       turn,
				MaxTurns:   maxTurns,
				Activity:   activity,
				UpdatedAt:  time.Now().UTC(),
			})
		}
	}

	for turn := 1; turn <= maxTurns; turn++ {
		if ctx.Err() != nil {
			return RoundOutcome{}, ctx.Err()
		}
		if req.IsCancelled != nil && req.IsCancelled() {
			return RoundOutcome{}, context.Canceled
		}

		if !wrapUpInjected && maxTurns >= 3 && turn == maxTurns-1 {
			// Inject wrap-up nudge when <=2 turns remain (e.g., turn 3 of 4, or turn 19 of 20).
			wrapUpInjected = true
			nudge := m.promptBuilder.WrapUpPrompt(maxTurns - turn + 1)
			if dialect == "anthropic_messages" {
				anthMsgs = appendAnthropicUserText(anthMsgs, nudge)
			} else {
				oaiMsgs = append(oaiMsgs, openAIMsg{Role: "user", Content: nudge})
			}
		}

		emit(turn, fmt.Sprintf("turn %d/%d querying %s", turn, maxTurns, req.Target.Model))

		var assistantText string
		type invokedTool struct {
			id   string
			name string
			args string
		}
		var invoked []invokedTool

		if dialect == "anthropic_messages" {
			text, calls, rawAssistant, err := m.callAnthropic(ctx, req.Target, req.SystemPrompt, anthMsgs, tools)
			if err != nil {
				return RoundOutcome{}, err
			}
			anthMsgs = append(anthMsgs, rawAssistant)
			assistantText = text
			for _, c := range calls {
				invoked = append(invoked, invokedTool{id: c.id, name: c.name, args: c.args})
			}
		} else {
			text, calls, rawAssistant, err := m.callOpenAI(ctx, req.Target, oaiMsgs, tools)
			if err != nil {
				return RoundOutcome{}, err
			}
			// Synthesize stable non-empty tool_call IDs when an upstream omits id (prevents HTTP 400).
			for i := range calls {
				if strings.TrimSpace(calls[i].ID) == "" {
					calls[i].ID = fmt.Sprintf("call_%d_%d", turn, i+1)
				}
			}
			rawAssistant.ToolCalls = calls
			oaiMsgs = append(oaiMsgs, rawAssistant)
			assistantText = text
			for _, c := range calls {
				invoked = append(invoked, invokedTool{id: c.ID, name: c.Function.Name, args: c.Function.Arguments})
			}
		}

		if len(invoked) > 0 {
			var anthToolResults []map[string]any
			for _, tc := range invoked {
				if ctx.Err() != nil || (req.IsCancelled != nil && req.IsCancelled()) {
					return RoundOutcome{}, context.Canceled
				}
				args := strings.TrimSpace(tc.args)
				if args == "" {
					args = "{}"
				}
				emit(turn, fmt.Sprintf("turn %d/%d running tool %s", turn, maxTurns, tc.name))

				var resultText string
				var paths []string
				var execErr error

				if !json.Valid([]byte(args)) {
					malformedRetries++
					if malformedRetries > 2 {
						return RoundOutcome{}, fmt.Errorf("tool %s received malformed JSON arguments >2 times: %q", tc.name, tc.args)
					}
					execErr = fmt.Errorf("malformed JSON arguments %q — retry with valid JSON object", tc.args)
					resultText = "ERROR: " + execErr.Error()
				} else if req.Sandbox == nil {
					execErr = errors.New("sandbox unavailable")
					resultText = "ERROR: sandbox unavailable"
				} else {
					resultText, paths, execErr = req.Sandbox.ExecuteTool(ctx, tc.name, args)
					if execErr != nil {
						resultText = "ERROR: " + execErr.Error()
					}
					if tc.name == "run_verify_command" && execErr == nil {
						var vres sandbox.VerifyExecResult
						if json.Unmarshal([]byte(resultText), &vres) == nil {
							executedCmds = append(executedCmds, types.ExecutedCommandResult{
								CommandID: vres.CommandID,
								Command:   vres.Command,
								Status:    vres.Status,
								ExitCode:  vres.ExitCode,
								Output:    vres.Output,
								Reason:    vres.Reason,
							})
						}
					}
				}

				rec := types.ToolCallRecord{
					Turn:           turn,
					Tool:           tc.name,
					Args:           args,
					PathsInspected: paths,
				}
				if execErr != nil {
					rec.Error = execErr.Error()
				}
				toolCalls = append(toolCalls, rec)
				inspectedPaths = append(inspectedPaths, paths...)

				if dialect == "anthropic_messages" {
					anthToolResults = append(anthToolResults, map[string]any{
						"type":        "tool_result",
						"tool_use_id": tc.id,
						"content":     resultText,
					})
				} else {
					oaiMsgs = append(oaiMsgs, openAIMsg{
						Role:       "tool",
						ToolCallID: tc.id,
						Content:    resultText,
					})
				}
			}
			if dialect == "anthropic_messages" {
				anthMsgs = append(anthMsgs, anthropicMsg{Role: "user", Content: anthToolResults})
			}
			continue
		}

		// No tool calls -> parse final JSON RoundResult.
		parsed, err := prompts.ParseRoundResult(assistantText)
		if err != nil {
			if parseRetries < 1 && turn < maxTurns {
				parseRetries++
				fixMsg := fmt.Sprintf("Your response could not be parsed as a valid RoundResult JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", err)
				if dialect == "anthropic_messages" {
					anthMsgs = appendAnthropicUserText(anthMsgs, fixMsg)
				} else {
					oaiMsgs = append(oaiMsgs, openAIMsg{Role: "user", Content: fixMsg})
				}
				continue
			}
			return RoundOutcome{}, fmt.Errorf("failed to parse reviewer RoundResult after turn %d: %w", turn, err)
		}

		// Unconditionally replace commands_run with deterministically observed executions
		// so models can neither hide failed runs nor hallucinate unexecuted command passes.
		if executedCmds == nil {
			executedCmds = []types.ExecutedCommandResult{}
		}
		parsed.Stage2CodeAndTests.CommandsRun = executedCmds

		evalOut := gate.EvaluateRound(gate.EvalInput{
			AuditType:               req.AuditType,
			SubstantiveRound:        req.SubstantiveRound,
			MaxRounds:               req.MaxRounds,
			PriorFindings:           req.PriorFindings,
			PriorRequestedCommands:  req.PriorRequestedCommands,
			HostCommandOutputs:      req.HostCommandOutputs,
			FilesInspectedThisRound: inspectedPaths,
			InlineRev:               req.InlineRev,
			Result:                  parsed,
		})

		// Force one corrective turn when Rule 1 detects premature closure without fresh disk read / inline hash change.
		if evalOut.NeedsRule1Retry && !rule1Retried && turn < maxTurns {
			rule1Retried = true
			rej := m.promptBuilder.Rule1RejectionPrompt(evalOut.UnverifiedFindingIDs)
			if dialect == "anthropic_messages" {
				anthMsgs = appendAnthropicUserText(anthMsgs, rej)
			} else {
				oaiMsgs = append(oaiMsgs, openAIMsg{Role: "user", Content: rej})
			}
			continue
		}

		var transcript []byte
		if dialect == "anthropic_messages" {
			transcript, _ = json.Marshal(anthMsgs)
		} else {
			transcript, _ = json.Marshal(oaiMsgs)
		}

		return RoundOutcome{
			Eval:       evalOut,
			UsedModel:  req.Target,
			Transcript: transcript,
			Dialect:    dialect,
			TurnsUsed:  turn,
			ToolCalls:  toolCalls,
		}, nil
	}

	return RoundOutcome{}, fmt.Errorf("reviewer %s exhausted max_turns (%d) without emitting a final verdict", req.Target.Alias, maxTurns)
}

func (m *MagpieAPIEngine) callOpenAI(ctx context.Context, target types.ModelConfig, msgs []openAIMsg, tools []toolSpec) (string, []openAIToolCall, openAIMsg, error) {
	oaiTools := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		oaiTools = append(oaiTools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.Parameters,
			},
		})
	}
	payload := map[string]any{
		"model":    target.Model,
		"messages": msgs,
		"tools":    oaiTools,
		"stream":   false,
	}
	if target.ReasoningEffort != "" {
		payload["reasoning_effort"] = target.ReasoningEffort
	}

	rawBody, err := json.Marshal(payload)
	if err != nil {
		return "", nil, openAIMsg{}, err
	}
	url := strings.TrimRight(m.cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(rawBody))
	if err != nil {
		return "", nil, openAIMsg{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+m.cfg.APIKey)
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return "", nil, openAIMsg{}, fmt.Errorf("POST %s failed: %w", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode >= 400 {
		return "", nil, openAIMsg{}, &httpStatusError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Role      string           `json:"role"`
				Content   any              `json:"content"`
				ToolCalls []openAIToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", nil, openAIMsg{}, fmt.Errorf("decode openai response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", nil, openAIMsg{}, errors.New("empty choices from magpie /chat/completions")
	}

	msg := parsed.Choices[0].Message
	text := extractTextContent(msg.Content)
	assistant := openAIMsg{
		Role:      "assistant",
		Content:   msg.Content,
		ToolCalls: msg.ToolCalls,
	}
	return text, msg.ToolCalls, assistant, nil
}

type anthCall struct {
	id   string
	name string
	args string
}

func (m *MagpieAPIEngine) callAnthropic(ctx context.Context, target types.ModelConfig, systemPrompt string, msgs []anthropicMsg, tools []toolSpec) (string, []anthCall, anthropicMsg, error) {
	anthTools := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		anthTools = append(anthTools, map[string]any{
			"name":         t.Name,
			"description":  t.Description,
			"input_schema": t.Parameters,
		})
	}
	payload := map[string]any{
		"model":      target.Model,
		"max_tokens": 8192,
		"system":     systemPrompt,
		"messages":   msgs,
		"tools":      anthTools,
		"stream":     false,
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return "", nil, anthropicMsg{}, err
	}
	url := strings.TrimRight(m.cfg.BaseURL, "/") + "/messages"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(rawBody))
	if err != nil {
		return "", nil, anthropicMsg{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	if m.cfg.APIKey != "" {
		req.Header.Set("x-api-key", m.cfg.APIKey)
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return "", nil, anthropicMsg{}, fmt.Errorf("POST %s failed: %w", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode >= 400 {
		return "", nil, anthropicMsg{}, &httpStatusError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}

	var parsed struct {
		Content []map[string]any `json:"content"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", nil, anthropicMsg{}, fmt.Errorf("decode anthropic response: %w", err)
	}

	var textParts []string
	var calls []anthCall
	for _, block := range parsed.Content {
		bt, _ := block["type"].(string)
		switch bt {
		case "text":
			if s, ok := block["text"].(string); ok {
				textParts = append(textParts, s)
			}
		case "tool_use":
			id, _ := block["id"].(string)
			name, _ := block["name"].(string)
			argBytes, _ := json.Marshal(block["input"])
			calls = append(calls, anthCall{id: id, name: name, args: string(argBytes)})
		}
	}
	assistant := anthropicMsg{Role: "assistant", Content: parsed.Content}
	return strings.Join(textParts, "\n"), calls, assistant, nil
}

func extractTextContent(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}
