package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	toolCompactionThresholdBytes = 256
	graceBatchOutputCapBytes     = 64 * 1024
	assistantCompactThreshold    = 4096
	maxToolCallsPerTurn          = 64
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
	cfg              config.MagpieConfig
	client           *http.Client
	promptBuilder    *prompts.Builder
	maxHTTPRetries   int
	retryBackoffBase time.Duration

	// disablePriorCompactionForTest disables prior-round transcript compaction exclusively for
	// white-box warm-resume parity tests (F-011). Always false in production.
	disablePriorCompactionForTest bool
}

func NewMagpieAPIEngine(cfg config.MagpieConfig, promptBuilder *prompts.Builder) *MagpieAPIEngine {
	timeout := cfg.RequestTimeoutSeconds
	if timeout <= 0 {
		timeout = 360
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder("")
	}
	return &MagpieAPIEngine{
		cfg: cfg,
		client: &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
		},
		promptBuilder:    promptBuilder,
		maxHTTPRetries:   2,
		retryBackoffBase: 2 * time.Second,
	}
}

func isTransientHTTPRetryError(parentCtx context.Context, err error) bool {
	if err == nil || parentCtx.Err() != nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "client.timeout") ||
		strings.Contains(msg, "timeout awaiting response headers") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "eof")
}

func isTransientHTTPStatus(code int) bool {
	return code == http.StatusInternalServerError ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

// doPostJSONWithRetry posts a JSON payload to Magpie with bounded exponential backoff retries
// on transient timeouts, unexpected EOFs, and 5xx gateway errors (never retrying user cancellation
// or deterministic 4xx client errors).
func (m *MagpieAPIEngine) doPostJSONWithRetry(ctx context.Context, url string, rawBody []byte, headers map[string]string) ([]byte, error) {
	retries := m.maxHTTPRetries
	if retries < 0 {
		retries = 0
	}
	backoff := m.retryBackoffBase
	if backoff <= 0 {
		backoff = 2 * time.Second
	}

	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(rawBody))
		if err != nil {
			return nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := m.client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("POST %s failed: %w", url, err)
			if attempt < retries && isTransientHTTPRetryError(ctx, err) {
				delay := backoff * time.Duration(1<<attempt)
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				}
				continue
			}
			return nil, lastErr
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("read response from %s failed: %w", url, readErr)
			if attempt < retries && isTransientHTTPRetryError(ctx, readErr) {
				delay := backoff * time.Duration(1<<attempt)
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				}
				continue
			}
			return nil, lastErr
		}
		if resp.StatusCode >= 400 {
			httpErr := &httpStatusError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(body))}
			if attempt < retries && isTransientHTTPStatus(resp.StatusCode) && ctx.Err() == nil {
				lastErr = httpErr
				delay := backoff * time.Duration(1<<attempt)
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				}
				continue
			}
			return nil, httpErr
		}
		return body, nil
	}
	return nil, lastErr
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

func mergeFailedCommands(existing, observed []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	out := append([]types.ExecutedCommandResult{}, existing...)
	for _, cr := range observed {
		if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
			dup := false
			for i, ex := range out {
				if ex.CommandID == cr.CommandID && slices.Equal(ex.Command, cr.Command) {
					out[i] = cr
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, cr)
			}
		}
	}
	return out
}

func (m *MagpieAPIEngine) RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) {
	roundStart := time.Now()
	candidates := []types.ModelConfig{req.Target}
	if req.AllowFailover {
		candidates = append(candidates, req.FallbackTargets...)
	}

	var allAttempts []types.AttemptTelemetry
	var allExecuted []types.ExecutedCommandResult
	carriedFailed := append([]types.ExecutedCommandResult{}, req.PriorFailedCommands...)
	var lastErr error
	var lastOut RoundOutcome

	for idx, cand := range candidates {
		attemptReq := req
		attemptReq.Target = cand
		attemptReq.PriorFailedCommands = carriedFailed
		if idx > 0 {
			// Cold restart whenever failover switches to a different candidate model/dialect.
			attemptReq.ColdStart = true
			attemptReq.PriorTranscript = nil
			attemptReq.PriorDialect = ""
		}
		out, err := m.runSingleCandidate(ctx, attemptReq, onProgress)
		allAttempts = append(allAttempts, out.Attempts...)
		allExecuted = append(allExecuted, out.ExecutedCmds...)
		carriedFailed = mergeFailedCommands(carriedFailed, out.ExecutedCmds)

		if err == nil {
			out.Attempts = allAttempts
			out.ExecutedCmds = allExecuted
			out.DurationMs = time.Since(roundStart).Milliseconds()
			return out, nil
		}
		lastErr = err
		lastOut = out
		if !req.AllowFailover || !isFailoverEligible(err) {
			return RoundOutcome{
				UsedModel:    out.UsedModel,
				Transcript:   out.Transcript,
				Dialect:      out.Dialect,
				TurnsUsed:    out.TurnsUsed,
				ToolCalls:    out.ToolCalls,
				Attempts:     allAttempts,
				ExecutedCmds: allExecuted,
				Warnings:     out.Warnings,
				DurationMs:   time.Since(roundStart).Milliseconds(),
			}, err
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
	return RoundOutcome{
		UsedModel:    lastOut.UsedModel,
		Transcript:   lastOut.Transcript,
		Dialect:      lastOut.Dialect,
		TurnsUsed:    lastOut.TurnsUsed,
		ToolCalls:    lastOut.ToolCalls,
		Attempts:     allAttempts,
		ExecutedCmds: allExecuted,
		Warnings:     lastOut.Warnings,
		DurationMs:   time.Since(roundStart).Milliseconds(),
	}, lastErr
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

func trimUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func compactToolOutputStub(toolName, rawArgs, rawOutput string) string {
	if len(rawOutput) <= toolCompactionThresholdBytes || strings.HasPrefix(rawOutput, "[Prior round ") {
		return rawOutput
	}
	if toolName == "run_verify_command" {
		var vres sandbox.VerifyExecResult
		if json.Unmarshal([]byte(rawOutput), &vres) == nil {
			if (vres.Status == "executed" && vres.ExitCode != 0) || vres.Status == "timeout" {
				return fmt.Sprintf("[Prior round run_verify_command(id=%s) FAILED (status=%s, exit_code=%d); re-run to verify fix]", vres.CommandID, vres.Status, vres.ExitCode)
			}
			return fmt.Sprintf("[Prior round run_verify_command(id=%s) status=%s exit_code=%d compacted (%d bytes)]", vres.CommandID, vres.Status, vres.ExitCode, len(rawOutput))
		}
	}
	argsSummary := strings.Join(strings.Fields(strings.TrimSpace(rawArgs)), " ")
	if len(argsSummary) > 120 {
		argsSummary = trimUTF8(argsSummary, 120) + "..."
	}
	if toolName == "" {
		toolName = "tool"
	}
	return fmt.Sprintf("[Prior round %s(%s) output compacted (%d bytes); re-read from disk if needed]", toolName, argsSummary, len(rawOutput))
}

func collapseMarkdownSection(text, heading, replacement string) string {
	idx := strings.Index(text, heading)
	if idx < 0 {
		return text
	}
	rest := text[idx+len(heading):]
	// Find next same-or-higher markdown heading ("\n### " or "\n## ").
	endOffset := len(rest)
	for _, marker := range []string{"\n### ", "\n## "} {
		if pos := strings.Index(rest, marker); pos >= 0 && pos < endOffset {
			endOffset = pos
		}
	}
	return text[:idx] + heading + "\n" + replacement + rest[endOffset:]
}

func compactPriorUserPrompt(text string) string {
	if len(text) <= 1024 {
		return text
	}
	out := collapseMarkdownSection(text, "### Prior Findings Ledger", "[Superseded prior findings ledger omitted; see latest ledger in current round]")
	out = collapseMarkdownSection(out, "#### Current Inline Text", "[Superseded inline artifact text omitted; see latest revision]")
	// Truncate huge historical author responses.
	if idx := strings.Index(out, "### Author Response / Rebuttal"); idx >= 0 {
		rest := out[idx+len("### Author Response / Rebuttal"):]
		endOffset := len(rest)
		for _, marker := range []string{"\n### ", "\n## "} {
			if pos := strings.Index(rest, marker); pos >= 0 && pos < endOffset {
				endOffset = pos
			}
		}
		if endOffset > 2048 {
			out = out[:idx] + "### Author Response / Rebuttal\n" + trimUTF8(strings.TrimSpace(rest[:endOffset]), 1024) + "\n...[prior author response truncated]" + rest[endOffset:]
		}
	}
	return out
}

func compactPriorAssistantText(text string) string {
	if len(text) <= assistantCompactThreshold || strings.HasPrefix(text, "[Prior round verdict compacted") {
		return text
	}
	if parsed, err := prompts.ParseRoundResult(text); err == nil {
		type miniFinding struct {
			ID       string              `json:"id"`
			Status   types.FindingStatus `json:"status"`
			Severity types.Severity      `json:"severity"`
			Location string              `json:"location"`
		}
		minis := make([]miniFinding, 0, len(parsed.Findings))
		for _, f := range parsed.Findings {
			minis = append(minis, miniFinding{ID: f.ID, Status: f.Status, Severity: f.Severity, Location: f.Location})
		}
		summaryObj := map[string]any{
			"verdict":  parsed.Verdict,
			"summary":  parsed.Summary,
			"findings": minis,
		}
		b, _ := json.Marshal(summaryObj)
		return fmt.Sprintf("[Prior round verdict compacted (%d bytes -> %d bytes)] %s", len(text), len(b), string(b))
	}
	return trimUTF8(text, 2048) + fmt.Sprintf("\n...[prior assistant text compacted from %d bytes]", len(text))
}

func jsonStringWireLen(s string) int {
	b, _ := json.Marshal(s)
	return len(b)
}

func fitStringToWireBudget(s, suffix string, maxWire int, lineBoundary bool) string {
	if maxWire < 2 {
		return ""
	}
	if jsonStringWireLen(s) <= maxWire {
		return s
	}
	if jsonStringWireLen(suffix) > maxWire {
		lo, hi := 0, len(suffix)
		best := ""
		for lo <= hi {
			mid := (lo + hi) / 2
			cand := trimUTF8(suffix, mid)
			if jsonStringWireLen(cand) <= maxWire {
				best = cand
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		return best
	}
	lo, hi := 0, len(s)
	best := suffix
	for lo <= hi {
		mid := (lo + hi) / 2
		prefix := trimUTF8(s, mid)
		if lineBoundary && mid < len(s) {
			if nl := strings.LastIndexByte(prefix, '\n'); nl >= 0 {
				prefix = prefix[:nl]
			} else {
				prefix = ""
			}
		}
		cand := prefix + suffix
		if jsonStringWireLen(cand) <= maxWire {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

func validateOpenAITranscript(msgs []openAIMsg) bool {
	if len(msgs) == 0 {
		return false
	}
	pendingTools := map[string]bool{}
	for i, m := range msgs {
		switch m.Role {
		case "system":
			if len(pendingTools) > 0 || i > 0 || len(m.ToolCalls) > 0 || m.ToolCallID != "" {
				return false
			}
		case "user":
			if len(pendingTools) > 0 || len(m.ToolCalls) > 0 || m.ToolCallID != "" {
				return false
			}
		case "assistant":
			if len(pendingTools) > 0 || m.ToolCallID != "" {
				return false
			}
			for _, tc := range m.ToolCalls {
				if tc.ID == "" || pendingTools[tc.ID] {
					return false
				}
				pendingTools[tc.ID] = true
			}
		case "tool":
			if len(m.ToolCalls) > 0 || m.ToolCallID == "" || !pendingTools[m.ToolCallID] {
				return false
			}
			delete(pendingTools, m.ToolCallID)
		default:
			return false
		}
	}
	return len(pendingTools) == 0
}

func compactPriorOpenAIMsgs(msgs []openAIMsg, maxBytes int) []openAIMsg {
	type callMeta struct {
		name string
		args string
	}
	callsByID := map[string]callMeta{}
	out := make([]openAIMsg, len(msgs))
	copy(out, msgs)

	for i := range out {
		switch out[i].Role {
		case "assistant":
			if len(out[i].ToolCalls) > 0 {
				for _, tc := range out[i].ToolCalls {
					callsByID[tc.ID] = callMeta{name: tc.Function.Name, args: tc.Function.Arguments}
				}
			}
			// F-007: Always compact >4KB historical assistant text even when accompanied by ToolCalls.
			if s := extractTextContent(out[i].Content); len(s) > assistantCompactThreshold {
				out[i].Content = compactPriorAssistantText(s)
			}
		case "tool":
			meta := callsByID[out[i].ToolCallID]
			s := extractTextContent(out[i].Content)
			out[i].Content = compactToolOutputStub(meta.name, meta.args, s)
		case "user":
			// Preserve initial Round 1 prompt (index 1); compact superseded reverify ledgers in later user messages.
			if i > 1 {
				s := extractTextContent(out[i].Content)
				out[i].Content = compactPriorUserPrompt(s)
			}
		}
	}

	// Enforce saved-transcript ceiling by dropping oldest complete middle turn groups
	// while keeping [system, initial_user] and preserving assistant(tool_calls)+tool pairing.
	if maxBytes > 0 {
		for len(out) > 4 {
			raw, _ := json.Marshal(out)
			if len(raw) <= maxBytes {
				break
			}
			dropEnd := 3
			if out[2].Role == "assistant" && len(out[2].ToolCalls) > 0 {
				for dropEnd < len(out) && out[dropEnd].Role == "tool" {
					dropEnd++
				}
			}
			if dropEnd >= len(out) {
				break
			}
			out = append(out[:2], out[dropEnd:]...)
		}
		// If still over maxBytes (e.g., oversized tool arguments, initial user prompt, final assistant
		// response, or huge system prompt), compact remaining fields cleanly while preserving pairing.
		if raw, _ := json.Marshal(out); len(raw) > maxBytes {
			for i := range out {
				if len(out[i].ToolCalls) > 0 {
					tcs := make([]openAIToolCall, len(out[i].ToolCalls))
					copy(tcs, out[i].ToolCalls)
					for j := range tcs {
						if len(tcs[j].Function.Arguments) > 256 {
							tcs[j].Function.Arguments = `{"_compacted":true}`
						}
					}
					out[i].ToolCalls = tcs
				}
			}
		}
		if raw, _ := json.Marshal(out); len(raw) > maxBytes {
			for i := len(out) - 1; i >= 0; i-- {
				if out[i].Role == "system" {
					continue
				}
				if s := extractTextContent(out[i].Content); len(s) > 1024 {
					out[i].Content = compactPriorAssistantText(s)
					if len(extractTextContent(out[i].Content)) > 1024 {
						out[i].Content = trimUTF8(extractTextContent(out[i].Content), 1024) + "...[compacted to fit soft_context_bytes]"
					}
					if raw2, _ := json.Marshal(out); len(raw2) <= maxBytes {
						break
					}
				}
			}
		}
		// Warm resume always refreshes oaiMsgs[0] with the current SystemPrompt on load, so compacting
		// an oversized saved system message loses zero runtime fidelity while strictly bounding disk size.
		if raw, _ := json.Marshal(out); len(raw) > maxBytes && len(out) > 0 && out[0].Role == "system" {
			if s := extractTextContent(out[0].Content); len(s) > 256 {
				out[0].Content = trimUTF8(s, 256) + "...[system compacted; refreshed on resume]"
			}
		}
	}
	return out
}

func validateAnthropicTranscript(msgs []anthropicMsg) bool {
	if len(msgs) == 0 || msgs[0].Role != "user" {
		return false
	}
	expectedToolUse := map[string]bool{}
	for i, m := range msgs {
		if m.Role != "user" && m.Role != "assistant" {
			return false
		}
		if i > 0 && msgs[i-1].Role == m.Role {
			return false
		}
		if m.Role == "assistant" {
			if len(expectedToolUse) > 0 {
				return false
			}
			if blocks, ok := asBlockSlice(m.Content); ok {
				for _, blk := range blocks {
					bt, _ := blk["type"].(string)
					if bt == "tool_result" {
						// Anthropic assistant messages may never contain tool_result blocks.
						return false
					}
					if bt == "tool_use" {
						id, _ := blk["id"].(string)
						if id == "" || expectedToolUse[id] {
							return false
						}
						expectedToolUse[id] = true
					}
				}
			}
		} else {
			if blocks, ok := asBlockSlice(m.Content); ok {
				sawNonToolResult := false
				for _, blk := range blocks {
					bt, _ := blk["type"].(string)
					if bt == "tool_use" {
						// Anthropic user messages may never contain tool_use blocks.
						return false
					}
					if bt == "tool_result" {
						// Anthropic Messages API requires all tool_result blocks to precede any non-tool_result blocks.
						if sawNonToolResult {
							return false
						}
						id, _ := blk["tool_use_id"].(string)
						if id == "" || !expectedToolUse[id] {
							return false
						}
						delete(expectedToolUse, id)
					} else {
						sawNonToolResult = true
					}
				}
			} else if len(expectedToolUse) > 0 {
				return false
			}
			if len(expectedToolUse) > 0 {
				return false
			}
		}
	}
	return len(expectedToolUse) == 0
}

func asBlockSlice(v any) ([]map[string]any, bool) {
	switch x := v.(type) {
	case []map[string]any:
		return x, true
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, item := range x {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	default:
		return nil, false
	}
}

func compactPriorAnthropicMsgs(msgs []anthropicMsg, maxBytes int) []anthropicMsg {
	type callMeta struct {
		name string
		args string
	}
	callsByID := map[string]callMeta{}
	out := make([]anthropicMsg, len(msgs))
	copy(out, msgs)

	for i := range out {
		switch out[i].Role {
		case "assistant":
			if blocks, ok := asBlockSlice(out[i].Content); ok {
				newBlocks := make([]map[string]any, 0, len(blocks))
				for _, blk := range blocks {
					cp := map[string]any{}
					for k, v := range blk {
						cp[k] = v
					}
					bt, _ := cp["type"].(string)
					if bt == "tool_use" {
						id, _ := cp["id"].(string)
						name, _ := cp["name"].(string)
						argB, _ := json.Marshal(cp["input"])
						callsByID[id] = callMeta{name: name, args: string(argB)}
					} else if bt == "text" {
						// F-007: Always compact >4KB historical text blocks even when tool_use blocks are also present.
						if s, ok := cp["text"].(string); ok && len(s) > assistantCompactThreshold {
							cp["text"] = compactPriorAssistantText(s)
						}
					}
					newBlocks = append(newBlocks, cp)
				}
				out[i].Content = newBlocks
			} else if s, ok := out[i].Content.(string); ok && len(s) > assistantCompactThreshold {
				out[i].Content = compactPriorAssistantText(s)
			}
		case "user":
			if blocks, ok := asBlockSlice(out[i].Content); ok {
				newBlocks := make([]map[string]any, 0, len(blocks))
				for _, blk := range blocks {
					cp := map[string]any{}
					for k, v := range blk {
						cp[k] = v
					}
					bt, _ := cp["type"].(string)
					switch bt {
					case "tool_result":
						id, _ := cp["tool_use_id"].(string)
						meta := callsByID[id]
						if s, ok := cp["content"].(string); ok {
							cp["content"] = compactToolOutputStub(meta.name, meta.args, s)
						}
					case "text":
						if i > 0 {
							if s, ok := cp["text"].(string); ok {
								cp["text"] = compactPriorUserPrompt(s)
							}
						}
					}
					newBlocks = append(newBlocks, cp)
				}
				out[i].Content = newBlocks
			} else if i > 0 {
				if s, ok := out[i].Content.(string); ok {
					out[i].Content = compactPriorUserPrompt(s)
				}
			}
		}
	}

	// Enforce saved-transcript ceiling keeping index 0 (initial user) and alternating user/assistant pairs.
	if maxBytes > 0 {
		for len(out) > 4 {
			raw, _ := json.Marshal(out)
			if len(raw) <= maxBytes {
				break
			}
			if out[1].Role == "assistant" && out[2].Role == "user" {
				out = append(out[:1], out[3:]...)
			} else {
				break
			}
		}
		// If still over maxBytes, compact oversized tool_use inputs and trim remaining text/tool_result blocks cleanly.
		if raw, _ := json.Marshal(out); len(raw) > maxBytes {
			for i := range out {
				if blocks, ok := asBlockSlice(out[i].Content); ok {
					for _, blk := range blocks {
						if bt, _ := blk["type"].(string); bt == "tool_use" {
							if argB, _ := json.Marshal(blk["input"]); len(argB) > 256 {
								blk["input"] = map[string]any{"_compacted": true}
							}
						}
					}
					out[i].Content = blocks
				}
			}
		}
		if raw, _ := json.Marshal(out); len(raw) > maxBytes {
			for i := len(out) - 1; i >= 0; i-- {
				if blocks, ok := asBlockSlice(out[i].Content); ok {
					for _, blk := range blocks {
						bt, _ := blk["type"].(string)
						if bt == "text" {
							if s, ok := blk["text"].(string); ok && len(s) > 1024 {
								blk["text"] = trimUTF8(s, 1024) + "...[compacted to fit soft_context_bytes]"
							}
						} else if bt == "tool_result" {
							if s, ok := blk["content"].(string); ok && len(s) > 256 {
								blk["content"] = trimUTF8(s, 256) + "...[compacted]"
							}
						}
					}
					out[i].Content = blocks
				} else if s, ok := out[i].Content.(string); ok && len(s) > 1024 {
					out[i].Content = trimUTF8(s, 1024) + "...[compacted to fit soft_context_bytes]"
				}
				if raw2, _ := json.Marshal(out); len(raw2) <= maxBytes {
					break
				}
			}
		}
	}
	return out
}

func (m *MagpieAPIEngine) runSingleCandidate(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) {
	candStart := time.Now()
	dialect := req.Target.APIFormat
	if dialect == "" {
		dialect = "openai_chat"
	}
	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = 20
	}
	hardCap := req.HardContextBytes
	if hardCap <= 0 {
		hardCap = config.DefaultHardContextBytes
	}
	softCap := req.SoftContextBytes
	if softCap <= 0 {
		softCap = config.DefaultSoftContextBytes
	}
	if softCap > hardCap {
		softCap = hardCap / 2
		if softCap <= 0 {
			softCap = hardCap
		}
	}

	var warnings []string
	if dialect == "anthropic_messages" {
		if eff := strings.TrimSpace(req.Target.ReasoningEffort); eff != "" && !strings.EqualFold(eff, "none") {
			warnings = append(warnings, fmt.Sprintf("reasoning_effort=%q is not supported by anthropic_messages dialect for %s; ignored", eff, req.Target.Alias))
		}
	}

	// Hard read-only enforcement: option_selection never exposes or allows run_verify_command.
	allowCmd := req.AuditType != types.AuditOptionSelection && req.Sandbox != nil && len(req.Sandbox.TrustedCommandIDs()) > 0
	tools := reviewerTools(allowCmd)

	var oaiMsgs []openAIMsg
	var anthMsgs []anthropicMsg

	canResume := !req.ColdStart && len(req.PriorTranscript) > 0 && req.PriorDialect == dialect
	if dialect == "anthropic_messages" {
		if canResume {
			if err := json.Unmarshal(req.PriorTranscript, &anthMsgs); err != nil || !validateAnthropicTranscript(anthMsgs) {
				anthMsgs = nil
			} else if !m.disablePriorCompactionForTest {
				anthMsgs = compactPriorAnthropicMsgs(anthMsgs, softCap)
			}
		}
		anthMsgs = appendAnthropicUserText(anthMsgs, req.UserPrompt)
	} else {
		if canResume {
			if err := json.Unmarshal(req.PriorTranscript, &oaiMsgs); err != nil || !validateOpenAITranscript(oaiMsgs) {
				oaiMsgs = nil
			} else {
				if !m.disablePriorCompactionForTest {
					oaiMsgs = compactPriorOpenAIMsgs(oaiMsgs, softCap)
				}
				// Refresh system prompt on warm resume so upgraded schemas/prompts take immediate effect.
				if len(oaiMsgs) > 0 && oaiMsgs[0].Role == "system" {
					oaiMsgs[0].Content = req.SystemPrompt
				} else {
					oaiMsgs = append([]openAIMsg{{Role: "system", Content: req.SystemPrompt}}, oaiMsgs...)
				}
			}
		}
		if len(oaiMsgs) == 0 {
			oaiMsgs = append(oaiMsgs, openAIMsg{Role: "system", Content: req.SystemPrompt})
		}
		oaiMsgs = append(oaiMsgs, openAIMsg{Role: "user", Content: req.UserPrompt})
	}

	var toolCalls []types.ToolCallRecord
	var inspectedEvs []types.FileEvidence
	var inspectedStagedPaths []string
	var inspectedStagedDigests []types.StagedEvidenceDigest
	var executedCmds []types.ExecutedCommandResult
	var candUsage types.TokenUsage
	malformedRetries := 0
	parseRetries := 0
	rule1Retried := false
	rule1CorrectionToolTurnsRemaining := 0
	wrapUpInjected := false
	finalTurnInjected := false
	byteNudgeInjected := false
	graceToolTurnsUsed := 0
	budgetExhausted := false
	currentTurn := 0

	makeAttempt := func(succeeded bool, err error) types.AttemptTelemetry {
		at := types.AttemptTelemetry{
			ModelAlias: req.Target.Alias,
			Model:      req.Target.Model,
			Succeeded:  succeeded,
			DurationMs: time.Since(candStart).Milliseconds(),
			Usage:      candUsage,
		}
		if err != nil {
			at.Error = err.Error()
		}
		return at
	}

	serializeDebugTranscript := func() []byte {
		if dialect == "anthropic_messages" {
			if len(anthMsgs) == 0 {
				return nil
			}
			saved := anthMsgs
			if !m.disablePriorCompactionForTest {
				if raw, _ := json.Marshal(saved); len(raw) > softCap {
					saved = compactPriorAnthropicMsgs(saved, softCap)
				}
			}
			b, _ := json.Marshal(saved)
			return b
		}
		if len(oaiMsgs) == 0 {
			return nil
		}
		saved := oaiMsgs
		if !m.disablePriorCompactionForTest {
			if raw, _ := json.Marshal(saved); len(raw) > softCap {
				saved = compactPriorOpenAIMsgs(saved, softCap)
			}
		}
		b, _ := json.Marshal(saved)
		return b
	}

	failOutcome := func(err error) (RoundOutcome, error) {
		return RoundOutcome{
			UsedModel:    req.Target,
			Transcript:   serializeDebugTranscript(),
			Dialect:      dialect,
			TurnsUsed:    currentTurn,
			ToolCalls:    toolCalls,
			ExecutedCmds: executedCmds,
			Attempts:     []types.AttemptTelemetry{makeAttempt(false, err)},
			Warnings:     warnings,
			DurationMs:   time.Since(candStart).Milliseconds(),
		}, err
	}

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
		currentTurn = turn
		if ctx.Err() != nil {
			return failOutcome(ctx.Err())
		}
		if req.IsCancelled != nil && req.IsCancelled() {
			return failOutcome(context.Canceled)
		}

		isFinalTurn := turn == maxTurns
		reqTools := tools
		if isFinalTurn {
			// Protocol-level forced wrap-up: omit tools on the final turn so models that tend
			// to make serial single-tool calls (e.g. Gemini) must emit a final JSON verdict.
			reqTools = nil
			if !finalTurnInjected {
				finalTurnInjected = true
				finalNudge := m.promptBuilder.FinalTurnWrapUpPrompt()
				if dialect == "anthropic_messages" {
					anthMsgs = appendAnthropicUserText(anthMsgs, finalNudge)
				} else {
					oaiMsgs = appendOpenAIUserText(oaiMsgs, finalNudge)
				}
			}
		}

		// Measure exact serialized provider request payload before sending.
		var rawBody []byte
		var buildErr error
		if dialect == "anthropic_messages" {
			rawBody, buildErr = buildAnthropicRequestBody(req.Target, req.SystemPrompt, anthMsgs, reqTools)
		} else {
			rawBody, buildErr = buildOpenAIRequestBody(req.Target, oaiMsgs, reqTools)
		}
		if buildErr != nil {
			return failOutcome(buildErr)
		}

		if len(rawBody) > hardCap {
			return failOutcome(fmt.Errorf("request payload (%d bytes) exceeds hard_context_bytes (%d); trim inline artifact or use cold_start", len(rawBody), hardCap))
		}

		turnTrigger := !isFinalTurn && maxTurns >= 3 && turn == maxTurns-1
		byteTrigger := !isFinalTurn && len(rawBody) >= softCap && (len(toolCalls) > 0 || turn >= 2)
		if !wrapUpInjected && (turnTrigger || byteTrigger) {
			wrapUpInjected = true
			if byteTrigger {
				byteNudgeInjected = true
			}
			nudge := m.promptBuilder.WrapUpPrompt(maxTurns - turn + 1)
			if dialect == "anthropic_messages" {
				anthMsgs = appendAnthropicUserText(anthMsgs, nudge)
				rawBody, buildErr = buildAnthropicRequestBody(req.Target, req.SystemPrompt, anthMsgs, reqTools)
			} else {
				oaiMsgs = appendOpenAIUserText(oaiMsgs, nudge)
				rawBody, buildErr = buildOpenAIRequestBody(req.Target, oaiMsgs, reqTools)
			}
			if buildErr != nil {
				return failOutcome(buildErr)
			}
			if len(rawBody) > hardCap {
				return failOutcome(fmt.Errorf("request payload (%d bytes) exceeds hard_context_bytes (%d) after wrap-up nudge", len(rawBody), hardCap))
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
			text, calls, rawAssistant, usage, err := m.callAnthropicRaw(ctx, rawBody)
			candUsage.Add(usage)
			if err != nil {
				return failOutcome(err)
			}
			anthMsgs = append(anthMsgs, rawAssistant)
			assistantText = text
			for _, c := range calls {
				invoked = append(invoked, invokedTool{id: c.id, name: c.name, args: c.args})
			}
		} else {
			text, calls, rawAssistant, usage, err := m.callOpenAIRaw(ctx, rawBody)
			candUsage.Add(usage)
			if err != nil {
				return failOutcome(err)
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
			// F-008: Bound per-turn tool-call count BEFORE execution so a pathological gateway
			// response can neither DoS tool execution nor overflow the 64 KiB grace-batch wire budget.
			if len(invoked) > maxToolCallsPerTurn {
				return failOutcome(fmt.Errorf("provider returned %d tool calls in a single turn (max allowed: %d)", len(invoked), maxToolCallsPerTurn))
			}
			allowRule1Grace := byteNudgeInjected && rule1CorrectionToolTurnsRemaining > 0
			turnDenyBase := byteNudgeInjected && !allowRule1Grace && graceToolTurnsUsed >= 1
			isGraceTurn := byteNudgeInjected && (allowRule1Grace || graceToolTurnsUsed == 0 || rule1Retried)
			graceBytesUsed := 0
			if allowRule1Grace {
				rule1CorrectionToolTurnsRemaining--
				if graceToolTurnsUsed == 0 {
					graceToolTurnsUsed = 1
				}
			} else if byteNudgeInjected && graceToolTurnsUsed == 0 {
				graceToolTurnsUsed++
			} else if rule1CorrectionToolTurnsRemaining > 0 {
				rule1CorrectionToolTurnsRemaining--
			}

			var anthToolResults []map[string]any
			for tcIdx, tc := range invoked {
				if ctx.Err() != nil || (req.IsCancelled != nil && req.IsCancelled()) {
					return failOutcome(context.Canceled)
				}
				args := strings.TrimSpace(tc.args)
				if args == "" {
					args = "{}"
				}
				emit(turn, fmt.Sprintf("turn %d/%d running tool %s", turn, maxTurns, tc.name))

				var resultText string
				var evs []types.FileEvidence
				var execErr error

				// During Rule 1 correction, always permit targeted read_file / git_diff verification reads
				// instead of letting the soft byte budget block corrective evidence gathering.
				denyThisTool := turnDenyBase && !(rule1Retried && (tc.name == "read_file" || tc.name == "git_diff"))
				if denyThisTool {
					budgetExhausted = true
					execErr = errors.New("context budget exhausted; stop exploring and emit your final JSON RoundResult now (mark unverified areas PARTIAL/OPEN rather than claiming PASS)")
					resultText = "ERROR: " + execErr.Error()
				} else if tc.name == "run_verify_command" && req.AuditType == types.AuditOptionSelection {
					execErr = errors.New("run_verify_command is disabled in read-only option_selection mode")
					resultText = "ERROR: " + execErr.Error()
				} else if !json.Valid([]byte(args)) {
					malformedRetries++
					if malformedRetries > 2 {
						return failOutcome(fmt.Errorf("tool %s received malformed JSON arguments >2 times: %q", tc.name, tc.args))
					}
					execErr = fmt.Errorf("malformed JSON arguments %q — retry with valid JSON object", tc.args)
					resultText = "ERROR: " + execErr.Error()
				} else if req.Sandbox == nil {
					execErr = errors.New("sandbox unavailable")
					resultText = "ERROR: sandbox unavailable"
				} else {
					resultText, evs, execErr = req.Sandbox.ExecuteToolWithEvidence(ctx, tc.name, args)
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

				// Enforce strict 64 KB batch output cap on grace turn measured by exact JSON-serialized
				// wire byte contribution (accounting for double-JSON escaping, errors, and markers)
				// and recompute FileEvidence strictly from delivered text.
				if isGraceTurn {
					const capNotice = "[grace-turn cap]"
					// Reserve 2 wire bytes (`""`) for each remaining pending tool result in this batch
					// so trailing empty results cannot push total serialized output past graceBatchOutputCapBytes.
					reservedForRemaining := (len(invoked) - 1 - tcIdx) * 2
					rem := graceBatchOutputCapBytes - graceBytesUsed - reservedForRemaining
					if rem < 2 {
						resultText = ""
						evs = nil
					} else if jsonStringWireLen(resultText) > rem {
						if execErr != nil {
							resultText = fitStringToWireBudget(resultText, capNotice, rem, false)
							evs = nil
						} else if tc.name == "git_diff" {
							var gr sandbox.GitResult
							if json.Unmarshal([]byte(resultText), &gr) == nil {
								const spliceMarker = "\n... [truncated; grace-turn output cap reached] ...\n"
								gr.Truncated = true
								lo, hi := 0, len(gr.Output)
								best := ""
								bestRaw := ""
								for lo <= hi {
									mid := (lo + hi) / 2
									prefix := trimUTF8(gr.Output, mid)
									// Cut strictly at a complete line boundary so a truncated diff line
									// can NEVER receive freshness credit before the splice marker.
									if mid < len(gr.Output) {
										if nl := strings.LastIndexByte(prefix, '\n'); nl >= 0 {
											prefix = prefix[:nl]
										} else {
											prefix = ""
										}
									}
									cand := prefix + spliceMarker
									grTry := gr
									grTry.Output = cand
									b, _ := json.Marshal(grTry)
									if jsonStringWireLen(string(b)) <= rem {
										best = cand
										bestRaw = string(b)
										lo = mid + 1
									} else {
										hi = mid - 1
									}
								}
								if bestRaw != "" {
									resultText = bestRaw
									if len(evs) > 0 && req.Sandbox != nil {
										type shaPair struct{ raw, lf string }
										prevSHAs := map[string]shaPair{}
										for _, pe := range evs {
											if pe.ContentSHA256 != "" || pe.ContentLFSHA256 != "" {
												prevSHAs[pe.Path] = shaPair{raw: pe.ContentSHA256, lf: pe.ContentLFSHA256}
											}
										}
										evs = sandbox.ExtractDiffEvidence(best, req.Sandbox.Root())
										for i := range evs {
											if !evs[i].IsDeletion {
												sp := prevSHAs[evs[i].Path]
												evs[i].ContentSHA256 = sp.raw
												evs[i].ContentLFSHA256 = sp.lf
											}
										}
									}
								} else {
									resultText = fitStringToWireBudget("", capNotice, rem, false)
									evs = nil
								}
							} else {
								resultText = fitStringToWireBudget(resultText, capNotice, rem, false)
								evs = nil
							}
						} else if tc.name == "read_file" {
							canonicalRel := ""
							origSHA := ""
							origLFSHA := ""
							if len(evs) > 0 {
								canonicalRel = evs[0].Path
								origSHA = evs[0].ContentSHA256
								origLFSHA = evs[0].ContentLFSHA256
							}
							marker := "\n" + capNotice
							resultText = fitStringToWireBudget(resultText, marker, rem, true)
							if canonicalRel != "" && strings.Contains(resultText, "\n") {
								evs = sandbox.ExtractReadFileEvidence(resultText, canonicalRel)
								for i := range evs {
									evs[i].ContentSHA256 = origSHA
									evs[i].ContentLFSHA256 = origLFSHA
								}
							} else {
								evs = nil
							}
						} else {
							resultText = fitStringToWireBudget(resultText, capNotice, rem, false)
							evs = nil
						}
					}
					graceBytesUsed += jsonStringWireLen(resultText)
				}

				var inspectedPathList []string
				pathSeen := map[string]bool{}
				for _, ev := range evs {
					if ev.Path != "" && !pathSeen[ev.Path] {
						pathSeen[ev.Path] = true
						inspectedPathList = append(inspectedPathList, ev.Path)
					}
				}
				rec := types.ToolCallRecord{
					Turn:           turn,
					Tool:           tc.name,
					Args:           args,
					PathsInspected: inspectedPathList,
				}
				if execErr != nil {
					rec.Error = execErr.Error()
				}
				toolCalls = append(toolCalls, rec)
				inspectedEvs = append(inspectedEvs, evs...)
				// F-004: Track delivered staged diff paths separately from working-tree FileEvidence
				// so non-LFS clean-filtered staged blobs require explicit git_diff(base="staged") inspection.
				if tc.name == "git_diff" && execErr == nil && req.Sandbox != nil {
					var da struct {
						Base string `json:"base"`
					}
					if json.Unmarshal([]byte(args), &da) == nil && strings.EqualFold(strings.TrimSpace(da.Base), "staged") {
						var gr sandbox.GitResult
						if json.Unmarshal([]byte(resultText), &gr) == nil && gr.Available {
							inspectedStagedPaths = append(inspectedStagedPaths, sandbox.ExtractDiffStagedPaths(gr.Output, req.Sandbox.Root())...)
							inspectedStagedDigests = append(inspectedStagedDigests, sandbox.ExtractDiffStagedDigests(gr.Output, req.Sandbox.Root())...)
						}
					}
				}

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

		// No tool calls -> parse final JSON RoundResult with audit-type-aware validation (F-017).
		parsed, err := prompts.ParseRoundResultForAuditType(assistantText, req.AuditType)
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
			return failOutcome(fmt.Errorf("failed to parse reviewer RoundResult after turn %d: %w", turn, err))
		}

		// Unconditionally replace commands_run with deterministically observed executions
		// so models can neither hide failed runs nor hallucinate unexecuted command passes.
		if executedCmds == nil {
			executedCmds = []types.ExecutedCommandResult{}
		}
		parsed.Stage2CodeAndTests.CommandsRun = executedCmds

		wsRoot := ""
		if req.Sandbox != nil {
			wsRoot = req.Sandbox.Root()
		}
		evalIn := gate.EvalInput{
			AuditType:                 req.AuditType,
			DeliveryMode:              req.DeliveryMode,
			TriageOnly:                req.TriageOnly,
			ColdStart:                 req.ColdStart,
			WorkspaceRoot:             wsRoot,
			SubstantiveRound:          req.SubstantiveRound,
			MaxRounds:                 req.MaxRounds,
			PriorVerdict:              req.PriorVerdict,
			PriorStage1Checks:         req.PriorStage1Checks,
			PriorFindings:             req.PriorFindings,
			PriorRequestedCommands:    req.PriorRequestedCommands,
			PriorFailedCommands:       req.PriorFailedCommands,
			PriorUnchangedPaths:       req.PriorUnchangedPaths,
			PriorUnchangedKnown:       req.PriorUnchangedKnown,
			PriorVerifiedStage1:       req.PriorVerifiedStage1,
			PriorVerifiedStage1Known:  req.PriorVerifiedStage1Known,
			TrustedCommands:           req.TrustedCommands,
			HostCommandOutputs:        req.HostCommandOutputs,
			InspectedEvidence:         inspectedEvs,
			RequiredInspectPaths:      req.RequiredInspectPaths,
			WorkspaceChangedFiles:     req.WorkspaceChangedFiles,
			WorkspaceChangedKnown:     req.WorkspaceChangedKnown,
			WorkspaceDocsOnlyEligible: req.WorkspaceDocsOnlyEligible,
			WorkspaceNonDocModePaths:  req.WorkspaceNonDocModePaths,
			WorkspaceDirtyFiles:       req.WorkspaceDirtyFiles,
			FilteredStagedFiles:       req.FilteredStagedFiles,
			InspectedStagedPaths:      inspectedStagedPaths,
			InspectedStagedDigests:    inspectedStagedDigests,
			CodeRevisionChanged:       req.CodeRevisionChanged,
			SubmittedOptionIDs:        req.SubmittedOptionIDs,
			BudgetExhausted:           budgetExhausted,
			InlineRev:                 req.InlineRev,
			Result:                    parsed,
		}
		pathFacts := gate.CapturePathFacts(evalIn)
		evalOut := gate.NewDecisionEngine().Evaluate(evalIn, pathFacts)

		// Force one corrective turn when Rule 1 detects premature closure/downgrade/relocation/ownership change.
		if evalOut.NeedsRule1Retry && !rule1Retried && turn < maxTurns {
			rule1Retried = true
			rule1CorrectionToolTurnsRemaining = 1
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
			saved := anthMsgs
			if !m.disablePriorCompactionForTest {
				if raw, _ := json.Marshal(saved); len(raw) > softCap {
					saved = compactPriorAnthropicMsgs(saved, softCap)
				}
			}
			transcript, _ = json.Marshal(saved)
			if (!m.disablePriorCompactionForTest && len(transcript) > softCap) || !validateAnthropicTranscript(saved) {
				transcript = nil
				warnings = append(warnings, fmt.Sprintf("saved anthropic transcript exceeded soft_context_bytes (%d) even after compaction; cleared for cold start next round", softCap))
			}
		} else {
			saved := oaiMsgs
			if !m.disablePriorCompactionForTest {
				if raw, _ := json.Marshal(saved); len(raw) > softCap {
					saved = compactPriorOpenAIMsgs(saved, softCap)
				}
			}
			transcript, _ = json.Marshal(saved)
			if (!m.disablePriorCompactionForTest && len(transcript) > softCap) || !validateOpenAITranscript(saved) {
				transcript = nil
				warnings = append(warnings, fmt.Sprintf("saved openai transcript exceeded soft_context_bytes (%d) even after compaction; cleared for cold start next round", softCap))
			}
		}

		var citedPaths []string
		if evalOut.Result != nil {
			citedPaths = gate.ExtractCitedWorkspacePathsWithFacts(evalOut.Result.Stage1PlanChecks, pathFacts)
		}
		if citedPaths == nil {
			citedPaths = []string{}
		}

		return RoundOutcome{
			Eval:                   evalOut,
			UsedModel:              req.Target,
			Transcript:             transcript,
			Dialect:                dialect,
			TurnsUsed:              turn,
			ToolCalls:              toolCalls,
			InspectedEvidence:      inspectedEvs,
			InspectedStagedPaths:   inspectedStagedPaths,
			InspectedStagedDigests: inspectedStagedDigests,
			CitedWorkspacePaths:    citedPaths,
			ExecutedCmds:           executedCmds,
			Attempts:               []types.AttemptTelemetry{makeAttempt(true, nil)},
			Warnings:               warnings,
			DurationMs:             time.Since(candStart).Milliseconds(),
		}, nil
	}

	return failOutcome(fmt.Errorf("reviewer %s exhausted max_turns (%d) without emitting a final verdict", req.Target.Alias, maxTurns))
}

func appendOpenAIUserText(msgs []openAIMsg, text string) []openAIMsg {
	if len(msgs) > 0 && msgs[len(msgs)-1].Role == "user" {
		if prev, ok := msgs[len(msgs)-1].Content.(string); ok {
			msgs[len(msgs)-1].Content = prev + "\n\n" + text
			return msgs
		}
	}
	return append(msgs, openAIMsg{Role: "user", Content: text})
}

func buildOpenAIRequestBody(target types.ModelConfig, msgs []openAIMsg, tools []toolSpec) ([]byte, error) {
	payload := map[string]any{
		"model":    target.Model,
		"messages": msgs,
		"stream":   false,
	}
	if len(tools) > 0 {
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
		payload["tools"] = oaiTools
	}
	if eff := strings.TrimSpace(target.ReasoningEffort); eff != "" && !strings.EqualFold(eff, "none") {
		payload["reasoning_effort"] = eff
	}
	return json.Marshal(payload)
}

func (m *MagpieAPIEngine) callOpenAIRaw(ctx context.Context, rawBody []byte) (string, []openAIToolCall, openAIMsg, types.TokenUsage, error) {
	usage := types.TokenUsage{Calls: 1}
	url := strings.TrimRight(m.cfg.BaseURL, "/") + "/chat/completions"
	headers := map[string]string{"Content-Type": "application/json"}
	if m.cfg.APIKey != "" {
		headers["Authorization"] = "Bearer " + m.cfg.APIKey
	}
	body, err := m.doPostJSONWithRetry(ctx, url, rawBody, headers)
	if err != nil {
		return "", nil, openAIMsg{}, usage, err
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Role      string           `json:"role"`
				Content   any              `json:"content"`
				ToolCalls []openAIToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens            int `json:"prompt_tokens"`
			CompletionTokens        int `json:"completion_tokens"`
			TotalTokens             int `json:"total_tokens"`
			PromptTokensDetails     *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			CompletionTokensDetails *struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", nil, openAIMsg{}, usage, fmt.Errorf("decode openai response: %w", err)
	}
	if parsed.Usage != nil {
		usage.PromptTokens = parsed.Usage.PromptTokens
		usage.CompletionTokens = parsed.Usage.CompletionTokens
		usage.TotalTokens = parsed.Usage.TotalTokens
		if usage.TotalTokens == 0 {
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		}
		if parsed.Usage.PromptTokensDetails != nil {
			usage.CacheReadTokens = parsed.Usage.PromptTokensDetails.CachedTokens
		}
		if parsed.Usage.CompletionTokensDetails != nil {
			usage.ReasoningTokens = parsed.Usage.CompletionTokensDetails.ReasoningTokens
		}
		usage.ReportedCalls = 1
		usage.UsageComplete = true
	}
	if len(parsed.Choices) == 0 {
		return "", nil, openAIMsg{}, usage, errors.New("empty choices from magpie /chat/completions")
	}

	msg := parsed.Choices[0].Message
	text := extractTextContent(msg.Content)
	assistant := openAIMsg{
		Role:      "assistant",
		Content:   msg.Content,
		ToolCalls: msg.ToolCalls,
	}
	return text, msg.ToolCalls, assistant, usage, nil
}

type anthCall struct {
	id   string
	name string
	args string
}

func buildAnthropicRequestBody(target types.ModelConfig, systemPrompt string, msgs []anthropicMsg, tools []toolSpec) ([]byte, error) {
	payload := map[string]any{
		"model":      target.Model,
		"max_tokens": 8192,
		"system":     systemPrompt,
		"messages":   msgs,
		"stream":     false,
	}
	if len(tools) > 0 {
		anthTools := make([]map[string]any, 0, len(tools))
		for _, t := range tools {
			anthTools = append(anthTools, map[string]any{
				"name":         t.Name,
				"description":  t.Description,
				"input_schema": t.Parameters,
			})
		}
		payload["tools"] = anthTools
	}
	return json.Marshal(payload)
}

func (m *MagpieAPIEngine) callAnthropicRaw(ctx context.Context, rawBody []byte) (string, []anthCall, anthropicMsg, types.TokenUsage, error) {
	usage := types.TokenUsage{Calls: 1}
	url := strings.TrimRight(m.cfg.BaseURL, "/") + "/messages"
	headers := map[string]string{
		"Content-Type":      "application/json",
		"anthropic-version": "2023-06-01",
	}
	if m.cfg.APIKey != "" {
		headers["x-api-key"] = m.cfg.APIKey
	}
	body, err := m.doPostJSONWithRetry(ctx, url, rawBody, headers)
	if err != nil {
		return "", nil, anthropicMsg{}, usage, err
	}

	var parsed struct {
		Content []map[string]any `json:"content"`
		Usage   *struct {
			InputTokens              int `json:"input_tokens"`
			OutputTokens             int `json:"output_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", nil, anthropicMsg{}, usage, fmt.Errorf("decode anthropic response: %w", err)
	}
	if parsed.Usage != nil {
		usage.PromptTokens = parsed.Usage.InputTokens
		usage.CompletionTokens = parsed.Usage.OutputTokens
		usage.CacheReadTokens = parsed.Usage.CacheReadInputTokens
		usage.CacheWriteTokens = parsed.Usage.CacheCreationInputTokens
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens + usage.CacheReadTokens + usage.CacheWriteTokens
		usage.ReportedCalls = 1
		usage.UsageComplete = true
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
	return strings.Join(textParts, "\n"), calls, assistant, usage, nil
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
