package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

// OpenAICompatProvider implements ProviderAdapter for OpenAI and OpenAI-compatible endpoints,
// supporting both /chat/completions (openai_chat) and /responses (openai_responses).
type OpenAICompatProvider struct {
	baseProvider
}

func NewOpenAICompatProvider(name string, cfg config.ProviderConfig) *OpenAICompatProvider {
	return &OpenAICompatProvider{
		baseProvider: newBaseProvider(name, config.ProviderTypeOpenAICompat, cfg),
	}
}

func (p *OpenAICompatProvider) authHeaders() map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if p.apiKey != "" {
		h["Authorization"] = "Bearer " + p.apiKey
	}
	return h
}

func (p *OpenAICompatProvider) DiscoverModels(ctx context.Context) ([]string, error) {
	body, err := p.probeGet(ctx, p.baseURL+"/models", p.authHeaders())
	if err != nil {
		return nil, err
	}
	return parseOpenAIModelsList(body)
}

func (p *OpenAICompatProvider) Health(ctx context.Context) EngineHealth {
	models, err := p.DiscoverModels(ctx)
	if err != nil {
		var pe *ProviderError
		if errors.As(err, &pe) && pe.HTTPStatus == 0 && pe.Err == nil {
			return EngineHealth{Reachable: false, Error: err.Error()}
		}
		if errors.As(err, &pe) && pe.HTTPStatus == 0 && pe.Code == "transport_error" {
			return EngineHealth{Reachable: false, Error: fmt.Sprintf("cannot reach %s at %s: %v", p.name, p.baseURL, err)}
		}
		if strings.Contains(err.Error(), "parse /models") {
			return EngineHealth{Reachable: true, Error: err.Error()}
		}
		return EngineHealth{Reachable: false, Error: err.Error()}
	}
	return EngineHealth{Reachable: true, AvailableModels: models}
}

func (p *OpenAICompatProvider) buildWireBody(req ProviderChatRequest) ([]byte, string, int, int, error) {
	dialect := strings.ToLower(strings.TrimSpace(req.Dialect))
	if dialect == "" {
		dialect = p.resolveDialect(req.Model)
	}
	maxOut := resolveEffectiveMaxOutput(req)
	maxReason := req.MaxReasoningTokens
	if maxReason == 0 && req.Pricing != nil && req.Pricing.ReasoningPer1M > 0 {
		maxReason = maxOut
	}
	switch dialect {
	case config.APIFormatOpenAIResponses:
		raw, err := buildOpenAIResponsesBody(req, maxOut)
		return raw, dialect, maxOut, maxReason, err
	case config.APIFormatOpenAIChat:
		useMaxCompletion := strings.TrimSpace(req.Model.ReasoningEffort) != "" && !strings.EqualFold(strings.TrimSpace(req.Model.ReasoningEffort), "none")
		raw, err := buildOpenAIChatBody(req, maxOut, useMaxCompletion)
		return raw, dialect, maxOut, maxReason, err
	default:
		return nil, dialect, 0, 0, fmt.Errorf("openai_compat provider %q does not support api_format %q", p.name, dialect)
	}
}

func (p *OpenAICompatProvider) estimateWireBytes(req ProviderChatRequest) (int, error) {
	raw, _, _, _, err := p.buildWireBody(req)
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}

func (p *OpenAICompatProvider) EstimateMaxBillableUnits(req ProviderChatRequest) (BillableUpperBound, error) {
	if req.BudgetEnforced && req.Pricing == nil {
		return BillableUpperBound{}, ErrUnknownModelPricing
	}
	raw, dialect, maxOut, maxReason, err := p.buildWireBody(req)
	if err != nil {
		return BillableUpperBound{}, err
	}
	var pricing types.ModelPricing
	if req.Pricing != nil {
		pricing = *req.Pricing
	}
	maxCost := ComputeMaxCostUSD(len(raw), maxOut, maxReason, pricing, p.billingOverheadMultiplier, p.billingMaxInputOverheadTokens)
	return BillableUpperBound{
		MaxInputTokens:     len(raw),
		MaxOutputTokens:    maxOut,
		MaxReasoningTokens: maxReason,
		MaxCostUSD:         maxCost,
		Pricing:            pricing,
		Source:             fmt.Sprintf("openai_compat:%s:wire_bytes", dialect),
		BoundUnenforced:    !req.BudgetEnforced,
	}, nil
}

func (p *OpenAICompatProvider) Chat(ctx context.Context, req ProviderChatRequest) (ProviderChatResponse, error) {
	raw, dialect, _, _, err := p.buildWireBody(req)
	if err != nil {
		return ProviderChatResponse{}, err
	}
	if dialect == config.APIFormatOpenAIResponses {
		body, err := p.postJSON(ctx, p.baseURL+"/responses", raw, p.authHeaders())
		if err != nil {
			return ProviderChatResponse{}, err
		}
		return parseOpenAIResponsesBody(p.name, body)
	}
	body, err := p.postJSON(ctx, p.baseURL+"/chat/completions", raw, p.authHeaders())
	if err != nil {
		return ProviderChatResponse{}, err
	}
	return parseOpenAIChatResponse(p.name, body)
}

func parseOpenAIModelsList(body []byte) ([]string, error) {
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("parse /models warning: %w", err)
	}
	models := make([]string, 0, len(parsed.Data))
	for _, d := range parsed.Data {
		if d.ID != "" {
			models = append(models, d.ID)
		}
	}
	return models, nil
}

type openAIWireToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type openAIWireMsg struct {
	Role       string               `json:"role"`
	Content    any                  `json:"content,omitempty"`
	ToolCalls  []openAIWireToolCall `json:"tool_calls,omitempty"`
	ToolCallID string               `json:"tool_call_id,omitempty"`
}

func buildOpenAIChatBody(req ProviderChatRequest, maxOut int, useMaxCompletionTokens bool) ([]byte, error) {
	msgs := make([]openAIWireMsg, 0, len(req.Messages)+1)
	hasLeadingSystem := len(req.Messages) > 0 && req.Messages[0].Role == "system"
	if req.SystemPrompt != "" && !hasLeadingSystem {
		msgs = append(msgs, openAIWireMsg{Role: "system", Content: req.SystemPrompt})
	}
	for i, m := range req.Messages {
		switch m.Role {
		case "system":
			content := m.Content
			if i == 0 && req.SystemPrompt != "" {
				content = req.SystemPrompt
			}
			msgs = append(msgs, openAIWireMsg{Role: "system", Content: content})
		case "user":
			msgs = append(msgs, openAIWireMsg{Role: "user", Content: m.Content})
		case "assistant":
			wm := openAIWireMsg{Role: "assistant"}
			if m.Content != "" || len(m.ToolCalls) == 0 {
				wm.Content = m.Content
			}
			if len(m.ToolCalls) > 0 {
				wm.ToolCalls = make([]openAIWireToolCall, 0, len(m.ToolCalls))
				for _, tc := range m.ToolCalls {
					var wc openAIWireToolCall
					wc.ID = tc.ID
					wc.Type = "function"
					wc.Function.Name = tc.Name
					wc.Function.Arguments = normalizeToolArgsJSON(tc.Arguments)
					wm.ToolCalls = append(wm.ToolCalls, wc)
				}
			}
			msgs = append(msgs, wm)
		case "tool":
			msgs = append(msgs, openAIWireMsg{
				Role:       "tool",
				ToolCallID: m.ToolCallID,
				Content:    m.Content,
			})
		}
	}

	payload := map[string]any{
		"model":    req.Model.Model,
		"messages": msgs,
		"stream":   false,
	}
	if len(req.Tools) > 0 {
		oaiTools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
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
	if eff := strings.TrimSpace(req.Model.ReasoningEffort); eff != "" && !strings.EqualFold(eff, "none") {
		payload["reasoning_effort"] = eff
	}
	if req.MaxOutputTokens > 0 || req.BudgetEnforced {
		if useMaxCompletionTokens {
			payload["max_completion_tokens"] = maxOut
		} else {
			payload["max_tokens"] = maxOut
		}
	}
	return json.Marshal(payload)
}

func parseOpenAIChatResponse(providerName string, body []byte) (ProviderChatResponse, error) {
	usage := types.TokenUsage{Calls: 1}
	var parsed struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Role      string               `json:"role"`
				Content   any                  `json:"content"`
				ToolCalls []openAIWireToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens        int `json:"prompt_tokens"`
			CompletionTokens    int `json:"completion_tokens"`
			TotalTokens         int `json:"total_tokens"`
			PromptTokensDetails *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			CompletionTokensDetails *struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderChatResponse{}, fmt.Errorf("decode %s /chat/completions response: %w", providerName, err)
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
		return ProviderChatResponse{}, fmt.Errorf("empty choices from %s /chat/completions", providerName)
	}
	choice := parsed.Choices[0]
	calls := make([]CanonicalToolCall, 0, len(choice.Message.ToolCalls))
	for i, tc := range choice.Message.ToolCalls {
		id := strings.TrimSpace(tc.ID)
		if id == "" {
			id = fmt.Sprintf("call_%d", i+1)
		}
		calls = append(calls, CanonicalToolCall{
			ID:        id,
			Name:      tc.Function.Name,
			Arguments: tc.Function.Arguments,
		})
	}
	return ProviderChatResponse{
		AssistantText:   extractTextFromOpenAIContent(choice.Message.Content),
		ToolCalls:       calls,
		Usage:           usage,
		RawFinishReason: choice.FinishReason,
	}, nil
}

func buildOpenAIResponsesBody(req ProviderChatRequest, maxOut int) ([]byte, error) {
	instructions := req.SystemPrompt
	inputItems := make([]map[string]any, 0, len(req.Messages))

	for i, m := range req.Messages {
		switch m.Role {
		case "system":
			if i == 0 && instructions == "" {
				instructions = m.Content
			}
		case "user":
			inputItems = append(inputItems, map[string]any{
				"type":    "message",
				"role":    "user",
				"content": m.Content,
			})
		case "assistant":
			if m.Content != "" {
				inputItems = append(inputItems, map[string]any{
					"type":    "message",
					"role":    "assistant",
					"content": m.Content,
				})
			}
			for _, tc := range m.ToolCalls {
				inputItems = append(inputItems, map[string]any{
					"type":      "function_call",
					"call_id":   tc.ID,
					"name":      tc.Name,
					"arguments": normalizeToolArgsJSON(tc.Arguments),
				})
			}
		case "tool":
			inputItems = append(inputItems, map[string]any{
				"type":    "function_call_output",
				"call_id": m.ToolCallID,
				"output":  m.Content,
			})
		}
	}

	payload := map[string]any{
		"model":  req.Model.Model,
		"input":  inputItems,
		"stream": false,
		"store":  false,
	}
	if instructions != "" {
		payload["instructions"] = instructions
	}
	if len(req.Tools) > 0 {
		respTools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			respTools = append(respTools, map[string]any{
				"type":        "function",
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.Parameters,
			})
		}
		payload["tools"] = respTools
	}
	if eff := strings.TrimSpace(req.Model.ReasoningEffort); eff != "" && !strings.EqualFold(eff, "none") {
		payload["reasoning"] = map[string]any{"effort": eff}
	}
	if req.MaxOutputTokens > 0 || req.BudgetEnforced {
		payload["max_output_tokens"] = maxOut
	}
	return json.Marshal(payload)
}

func parseOpenAIResponsesBody(providerName string, body []byte) (ProviderChatResponse, error) {
	usage := types.TokenUsage{Calls: 1}
	var parsed struct {
		Status     string `json:"status"`
		OutputText string `json:"output_text"`
		Output     []struct {
			Type      string `json:"type"`
			ID        string `json:"id"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Text      string `json:"text"`
			Content   []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage *struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			TotalTokens        int `json:"total_tokens"`
			InputTokensDetails *struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails *struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderChatResponse{}, fmt.Errorf("decode %s /responses response: %w", providerName, err)
	}
	if parsed.Usage != nil {
		usage.PromptTokens = parsed.Usage.InputTokens
		usage.CompletionTokens = parsed.Usage.OutputTokens
		usage.TotalTokens = parsed.Usage.TotalTokens
		if usage.TotalTokens == 0 {
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		}
		if parsed.Usage.InputTokensDetails != nil {
			usage.CacheReadTokens = parsed.Usage.InputTokensDetails.CachedTokens
		}
		if parsed.Usage.OutputTokensDetails != nil {
			usage.ReasoningTokens = parsed.Usage.OutputTokensDetails.ReasoningTokens
		}
		usage.ReportedCalls = 1
		usage.UsageComplete = true
	}

	var textParts []string
	var calls []CanonicalToolCall
	for _, item := range parsed.Output {
		switch item.Type {
		case "message":
			for _, c := range item.Content {
				if (c.Type == "output_text" || c.Type == "text" || c.Type == "") && c.Text != "" {
					textParts = append(textParts, c.Text)
				}
			}
		case "output_text":
			if item.Text != "" {
				textParts = append(textParts, item.Text)
			}
		case "function_call":
			callID := strings.TrimSpace(item.CallID)
			if callID == "" {
				callID = strings.TrimSpace(item.ID)
			}
			if callID == "" {
				callID = fmt.Sprintf("call_resp_%d", len(calls)+1)
			}
			calls = append(calls, CanonicalToolCall{
				ID:        callID,
				Name:      item.Name,
				Arguments: normalizeToolArgsJSON(item.Arguments),
			})
		}
	}
	if len(textParts) == 0 && parsed.OutputText != "" {
		textParts = append(textParts, parsed.OutputText)
	}
	if len(parsed.Output) == 0 && len(textParts) == 0 && len(calls) == 0 {
		return ProviderChatResponse{}, fmt.Errorf("empty output from %s /responses", providerName)
	}
	return ProviderChatResponse{
		AssistantText:   strings.Join(textParts, "\n"),
		ToolCalls:       calls,
		Usage:           usage,
		RawFinishReason: parsed.Status,
	}, nil
}
