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

// OllamaProvider implements ProviderAdapter for local or private Ollama servers (/api/chat, /api/tags).
type OllamaProvider struct {
	baseProvider
}

func NewOllamaProvider(name string, cfg config.ProviderConfig) *OllamaProvider {
	return &OllamaProvider{
		baseProvider: newBaseProvider(name, config.ProviderTypeOllama, cfg),
	}
}

func (p *OllamaProvider) headers() map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if p.apiKey != "" {
		h["Authorization"] = "Bearer " + p.apiKey
	}
	return h
}

func (p *OllamaProvider) DiscoverModels(ctx context.Context) ([]string, error) {
	body, err := p.probeGet(ctx, p.baseURL+"/api/tags", p.headers())
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("parse /api/tags warning: %w", err)
	}
	models := make([]string, 0, len(parsed.Models))
	for _, m := range parsed.Models {
		if m.Name != "" {
			models = append(models, m.Name)
		}
	}
	return models, nil
}

func (p *OllamaProvider) Health(ctx context.Context) EngineHealth {
	models, err := p.DiscoverModels(ctx)
	if err != nil {
		var pe *ProviderError
		if errors.As(err, &pe) && pe.HTTPStatus == 0 && pe.Code == "transport_error" {
			return EngineHealth{Reachable: false, Error: fmt.Sprintf("cannot reach %s at %s: %v", p.name, p.baseURL, err)}
		}
		if strings.Contains(err.Error(), "parse /api/tags") {
			return EngineHealth{Reachable: true, Error: err.Error()}
		}
		return EngineHealth{Reachable: false, Error: err.Error()}
	}
	return EngineHealth{Reachable: true, AvailableModels: models}
}

func (p *OllamaProvider) buildWireBody(req ProviderChatRequest) ([]byte, int, error) {
	dialect := strings.ToLower(strings.TrimSpace(req.Dialect))
	if dialect == "" {
		dialect = p.resolveDialect(req.Model)
	}
	if dialect != config.APIFormatOllamaChat {
		return nil, 0, fmt.Errorf("ollama provider %q does not support api_format %q", p.name, dialect)
	}

	msgs := make([]map[string]any, 0, len(req.Messages)+1)
	hasLeadingSystem := len(req.Messages) > 0 && req.Messages[0].Role == "system"
	if req.SystemPrompt != "" && !hasLeadingSystem {
		msgs = append(msgs, map[string]any{"role": "system", "content": req.SystemPrompt})
	}
	for i, m := range req.Messages {
		switch m.Role {
		case "system":
			content := m.Content
			if i == 0 && req.SystemPrompt != "" {
				content = req.SystemPrompt
			}
			msgs = append(msgs, map[string]any{"role": "system", "content": content})
		case "user":
			msgs = append(msgs, map[string]any{"role": "user", "content": m.Content})
		case "assistant":
			entry := map[string]any{"role": "assistant", "content": m.Content}
			if len(m.ToolCalls) > 0 {
				tcs := make([]map[string]any, 0, len(m.ToolCalls))
				for _, tc := range m.ToolCalls {
					tcs = append(tcs, map[string]any{
						"function": map[string]any{
							"name":      tc.Name,
							"arguments": parseJSONArgsOrEmpty(tc.Arguments),
						},
					})
				}
				entry["tool_calls"] = tcs
			}
			msgs = append(msgs, entry)
		case "tool":
			entry := map[string]any{"role": "tool", "content": m.Content}
			if m.ToolName != "" {
				entry["tool_name"] = m.ToolName
			}
			msgs = append(msgs, entry)
		}
	}

	maxOut := resolveEffectiveMaxOutput(req)
	payload := map[string]any{
		"model":    req.Model.Model,
		"messages": msgs,
		"stream":   false,
	}
	if len(req.Tools) > 0 {
		oTools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			oTools = append(oTools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  t.Parameters,
				},
			})
		}
		payload["tools"] = oTools
	}
	if req.MaxOutputTokens > 0 || req.BudgetEnforced {
		payload["options"] = map[string]any{
			"num_predict": maxOut,
		}
	}
	raw, err := json.Marshal(payload)
	return raw, maxOut, err
}

func (p *OllamaProvider) estimateWireBytes(req ProviderChatRequest) (int, error) {
	raw, _, err := p.buildWireBody(req)
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}

func (p *OllamaProvider) EstimateMaxBillableUnits(req ProviderChatRequest) (BillableUpperBound, error) {
	raw, maxOut, err := p.buildWireBody(req)
	if err != nil {
		return BillableUpperBound{}, err
	}
	var pricing types.ModelPricing
	if req.Pricing != nil {
		pricing = *req.Pricing
	}
	maxCost := ComputeMaxCostUSD(len(raw), maxOut, req.MaxReasoningTokens, pricing, p.billingOverheadMultiplier, p.billingMaxInputOverheadTokens)
	return BillableUpperBound{
		MaxInputTokens:     len(raw),
		MaxOutputTokens:    maxOut,
		MaxReasoningTokens: req.MaxReasoningTokens,
		MaxCostUSD:         maxCost,
		Pricing:            pricing,
		Source:             "ollama:ollama_chat:wire_bytes",
		BoundUnenforced:    !req.BudgetEnforced,
	}, nil
}

func (p *OllamaProvider) Chat(ctx context.Context, req ProviderChatRequest) (ProviderChatResponse, error) {
	raw, _, err := p.buildWireBody(req)
	if err != nil {
		return ProviderChatResponse{}, err
	}
	body, err := p.postJSON(ctx, p.baseURL+"/api/chat", raw, p.headers())
	if err != nil {
		return ProviderChatResponse{}, err
	}

	usage := types.TokenUsage{Calls: 1}
	var parsed struct {
		Done       bool   `json:"done"`
		DoneReason string `json:"done_reason"`
		Message    struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
		PromptEvalCount *int `json:"prompt_eval_count"`
		EvalCount       *int `json:"eval_count"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderChatResponse{}, fmt.Errorf("decode %s /api/chat response: %w", p.name, err)
	}
	if parsed.PromptEvalCount != nil || parsed.EvalCount != nil {
		if parsed.PromptEvalCount != nil {
			usage.PromptTokens = *parsed.PromptEvalCount
		}
		if parsed.EvalCount != nil {
			usage.CompletionTokens = *parsed.EvalCount
		}
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
		usage.ReportedCalls = 1
		usage.UsageComplete = true
	}

	calls := make([]CanonicalToolCall, 0, len(parsed.Message.ToolCalls))
	for i, tc := range parsed.Message.ToolCalls {
		callID := strings.TrimSpace(tc.ID)
		if callID == "" {
			callID = fmt.Sprintf("ollama_call_%d", i+1)
		}
		argsStr := "{}"
		if trimmed := strings.TrimSpace(string(tc.Function.Arguments)); trimmed != "" && trimmed != "null" {
			if trimmed[0] == '"' {
				var unquoted string
				if json.Unmarshal(tc.Function.Arguments, &unquoted) == nil {
					argsStr = normalizeToolArgsJSON(unquoted)
				}
			} else {
				argsStr = trimmed
			}
		}
		calls = append(calls, CanonicalToolCall{
			ID:        callID,
			Name:      tc.Function.Name,
			Arguments: argsStr,
		})
	}
	return ProviderChatResponse{
		AssistantText:   parsed.Message.Content,
		ToolCalls:       calls,
		Usage:           usage,
		RawFinishReason: parsed.DoneReason,
	}, nil
}
