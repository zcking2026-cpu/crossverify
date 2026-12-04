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

const anthropicAPIVersion = "2023-06-01"

// AnthropicProvider implements ProviderAdapter for Anthropic's native /v1/messages API.
type AnthropicProvider struct {
	baseProvider
}

func NewAnthropicProvider(name string, cfg config.ProviderConfig) *AnthropicProvider {
	return &AnthropicProvider{
		baseProvider: newBaseProvider(name, config.ProviderTypeAnthropic, cfg),
	}
}

func (p *AnthropicProvider) endpoint(pathSuffix string) string {
	base := strings.TrimRight(p.baseURL, "/")
	if strings.HasSuffix(base, "/v1") {
		return base + pathSuffix
	}
	return base + "/v1" + pathSuffix
}

func (p *AnthropicProvider) headers() map[string]string {
	h := map[string]string{
		"Content-Type":      "application/json",
		"anthropic-version": anthropicAPIVersion,
	}
	if p.apiKey != "" {
		h["x-api-key"] = p.apiKey
	}
	return h
}

func (p *AnthropicProvider) DiscoverModels(ctx context.Context) ([]string, error) {
	body, err := p.probeGet(ctx, p.endpoint("/models"), p.headers())
	if err != nil {
		return nil, err
	}
	return parseOpenAIModelsList(body)
}

func (p *AnthropicProvider) Health(ctx context.Context) EngineHealth {
	models, err := p.DiscoverModels(ctx)
	if err != nil {
		var pe *ProviderError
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

func resolveAnthropicThinkingBudget(req ProviderChatRequest, enableEffortMapping bool) int {
	if req.MaxReasoningTokens > 0 {
		return req.MaxReasoningTokens
	}
	if !enableEffortMapping {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(req.Model.ReasoningEffort)) {
	case "low":
		return 2048
	case "medium":
		return 4096
	case "high":
		return 8192
	case "xhigh":
		return 16384
	default:
		return 0
	}
}

func (p *AnthropicProvider) buildWireBody(req ProviderChatRequest) ([]byte, int, int, error) {
	dialect := strings.ToLower(strings.TrimSpace(req.Dialect))
	if dialect == "" {
		dialect = p.resolveDialect(req.Model)
	}
	if dialect != config.APIFormatAnthropicMessages {
		return nil, 0, 0, fmt.Errorf("anthropic provider %q does not support api_format %q", p.name, dialect)
	}
	return buildAnthropicMessagesBody(req, true)
}

func (p *AnthropicProvider) estimateWireBytes(req ProviderChatRequest) (int, error) {
	raw, _, _, err := p.buildWireBody(req)
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}

func (p *AnthropicProvider) EstimateMaxBillableUnits(req ProviderChatRequest) (BillableUpperBound, error) {
	if req.BudgetEnforced && req.Pricing == nil {
		return BillableUpperBound{}, ErrUnknownModelPricing
	}
	raw, maxOut, maxReason, err := p.buildWireBody(req)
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
		Source:             "anthropic:anthropic_messages:wire_bytes",
		BoundUnenforced:    !req.BudgetEnforced,
	}, nil
}

func (p *AnthropicProvider) Chat(ctx context.Context, req ProviderChatRequest) (ProviderChatResponse, error) {
	raw, _, _, err := p.buildWireBody(req)
	if err != nil {
		return ProviderChatResponse{}, err
	}
	body, err := p.postJSON(ctx, p.endpoint("/messages"), raw, p.headers())
	if err != nil {
		return ProviderChatResponse{}, err
	}
	return parseAnthropicMessagesResponse(p.name, body)
}

type anthWireMsg struct {
	Role    string           `json:"role"`
	Content []map[string]any `json:"content"`
}

func buildAnthropicMessagesBody(req ProviderChatRequest, enableEffortThinking bool) ([]byte, int, int, error) {
	sysText := req.SystemPrompt
	anthMsgs := make([]anthWireMsg, 0, len(req.Messages))

	cacheBreakpoints := 0
	if sysText != "" {
		cacheBreakpoints++
	}

	appendUserBlocks := func(blocks []map[string]any, toolResultFirst bool) {
		if len(anthMsgs) > 0 && anthMsgs[len(anthMsgs)-1].Role == "user" {
			existing := anthMsgs[len(anthMsgs)-1].Content
			if toolResultFirst {
				// Keep tool_result blocks strictly before any non-tool_result blocks.
				var toolRes, others []map[string]any
				for _, b := range existing {
					if bt, _ := b["type"].(string); bt == "tool_result" {
						toolRes = append(toolRes, b)
					} else {
						others = append(others, b)
					}
				}
				merged := make([]map[string]any, 0, len(existing)+len(blocks))
				merged = append(merged, toolRes...)
				merged = append(merged, blocks...)
				merged = append(merged, others...)
				anthMsgs[len(anthMsgs)-1].Content = merged
			} else {
				anthMsgs[len(anthMsgs)-1].Content = append(existing, blocks...)
			}
			return
		}
		anthMsgs = append(anthMsgs, anthWireMsg{Role: "user", Content: blocks})
	}

	for i, m := range req.Messages {
		switch m.Role {
		case "system":
			if i == 0 && sysText == "" {
				sysText = m.Content
				if sysText != "" && cacheBreakpoints == 0 {
					cacheBreakpoints++
				}
			}
		case "user":
			if m.Content == "" && len(anthMsgs) > 0 && anthMsgs[len(anthMsgs)-1].Role == "user" {
				continue
			}
			textVal := m.Content
			if textVal == "" {
				textVal = " "
			}
			blk := map[string]any{"type": "text", "text": textVal}
			if m.CacheHint && cacheBreakpoints < 4 {
				blk["cache_control"] = map[string]any{"type": "ephemeral"}
				cacheBreakpoints++
			}
			appendUserBlocks([]map[string]any{blk}, false)
		case "tool":
			blk := map[string]any{
				"type":        "tool_result",
				"tool_use_id": m.ToolCallID,
				"content":     m.Content,
			}
			if m.CacheHint && cacheBreakpoints < 4 {
				blk["cache_control"] = map[string]any{"type": "ephemeral"}
				cacheBreakpoints++
			}
			appendUserBlocks([]map[string]any{blk}, true)
		case "assistant":
			blocks := make([]map[string]any, 0, 1+len(m.ToolCalls))
			if m.Content != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				blocks = append(blocks, map[string]any{
					"type":  "tool_use",
					"id":    tc.ID,
					"name":  tc.Name,
					"input": parseJSONArgsOrEmpty(tc.Arguments),
				})
			}
			if len(blocks) == 0 {
				blocks = append(blocks, map[string]any{"type": "text", "text": ""})
			}
			anthMsgs = append(anthMsgs, anthWireMsg{Role: "assistant", Content: blocks})
		}
	}

	maxOut := resolveEffectiveMaxOutput(req)
	thinkingBudget := resolveAnthropicThinkingBudget(req, enableEffortThinking)
	if thinkingBudget > 0 && maxOut <= thinkingBudget {
		// Anthropic API strictly requires max_tokens > thinking.budget_tokens.
		maxOut += thinkingBudget
	}

	payload := map[string]any{
		"model":      req.Model.Model,
		"max_tokens": maxOut,
		"messages":   anthMsgs,
		"stream":     false,
	}
	if sysText != "" {
		payload["system"] = []map[string]any{{
			"type":          "text",
			"text":          sysText,
			"cache_control": map[string]any{"type": "ephemeral"},
		}}
	}
	if thinkingBudget > 0 {
		payload["thinking"] = map[string]any{
			"type":          "enabled",
			"budget_tokens": thinkingBudget,
		}
	}
	if len(req.Tools) > 0 {
		anthTools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			anthTools = append(anthTools, map[string]any{
				"name":         t.Name,
				"description":  t.Description,
				"input_schema": t.Parameters,
			})
		}
		payload["tools"] = anthTools
	}
	raw, err := json.Marshal(payload)
	return raw, maxOut, thinkingBudget, err
}

func parseAnthropicMessagesResponse(providerName string, body []byte) (ProviderChatResponse, error) {
	usage := types.TokenUsage{Calls: 1}
	var parsed struct {
		StopReason string           `json:"stop_reason"`
		Content    []map[string]any `json:"content"`
		Usage      *struct {
			InputTokens              int `json:"input_tokens"`
			OutputTokens             int `json:"output_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderChatResponse{}, fmt.Errorf("decode %s /messages response: %w", providerName, err)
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
	var calls []CanonicalToolCall
	for i, block := range parsed.Content {
		bt, _ := block["type"].(string)
		switch bt {
		case "text":
			if s, ok := block["text"].(string); ok {
				textParts = append(textParts, s)
			}
		case "tool_use":
			id, _ := block["id"].(string)
			if strings.TrimSpace(id) == "" {
				id = fmt.Sprintf("tu_%d", i+1)
			}
			name, _ := block["name"].(string)
			argBytes, _ := json.Marshal(block["input"])
			if len(argBytes) == 0 || string(argBytes) == "null" {
				argBytes = []byte("{}")
			}
			calls = append(calls, CanonicalToolCall{
				ID:        id,
				Name:      name,
				Arguments: string(argBytes),
			})
		}
	}
	return ProviderChatResponse{
		AssistantText:   strings.Join(textParts, "\n"),
		ToolCalls:       calls,
		Usage:           usage,
		RawFinishReason: parsed.StopReason,
	}, nil
}
