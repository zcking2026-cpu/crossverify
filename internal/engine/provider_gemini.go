package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

// GeminiProvider implements ProviderAdapter for Google Gemini's native /v1beta API.
type GeminiProvider struct {
	baseProvider
}

func NewGeminiProvider(name string, cfg config.ProviderConfig) *GeminiProvider {
	return &GeminiProvider{
		baseProvider: newBaseProvider(name, config.ProviderTypeGoogleGemini, cfg),
	}
}

func (p *GeminiProvider) endpoint(pathSuffix string) string {
	base := strings.TrimRight(p.baseURL, "/")
	if strings.HasSuffix(base, "/v1beta") {
		return base + pathSuffix
	}
	return base + "/v1beta" + pathSuffix
}

func (p *GeminiProvider) headers() map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if p.apiKey != "" {
		h["x-goog-api-key"] = p.apiKey
	}
	return h
}

func (p *GeminiProvider) DiscoverModels(ctx context.Context) ([]string, error) {
	body, err := p.probeGet(ctx, p.endpoint("/models"), p.headers())
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("parse /v1beta/models warning: %w", err)
	}
	models := make([]string, 0, len(parsed.Models))
	for _, m := range parsed.Models {
		name := strings.TrimPrefix(strings.TrimSpace(m.Name), "models/")
		if name != "" {
			models = append(models, name)
		}
	}
	return models, nil
}

func (p *GeminiProvider) Health(ctx context.Context) EngineHealth {
	models, err := p.DiscoverModels(ctx)
	if err != nil {
		var pe *ProviderError
		if errors.As(err, &pe) && pe.HTTPStatus == 0 && pe.Code == "transport_error" {
			return EngineHealth{Reachable: false, Error: fmt.Sprintf("cannot reach %s at %s: %v", p.name, p.baseURL, err)}
		}
		if strings.Contains(err.Error(), "parse /v1beta/models") {
			return EngineHealth{Reachable: true, Error: err.Error()}
		}
		return EngineHealth{Reachable: false, Error: err.Error()}
	}
	return EngineHealth{Reachable: true, AvailableModels: models}
}

func resolveGeminiThinkingBudget(req ProviderChatRequest) int {
	if req.MaxReasoningTokens > 0 {
		return req.MaxReasoningTokens
	}
	switch strings.ToLower(strings.TrimSpace(req.Model.ReasoningEffort)) {
	case "low":
		return 1024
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

func (p *GeminiProvider) buildWireBody(req ProviderChatRequest) ([]byte, int, int, error) {
	dialect := strings.ToLower(strings.TrimSpace(req.Dialect))
	if dialect == "" {
		dialect = p.resolveDialect(req.Model)
	}
	if dialect != config.APIFormatGeminiGenerateContent {
		return nil, 0, 0, fmt.Errorf("google_gemini provider %q does not support api_format %q", p.name, dialect)
	}

	type geminiContent struct {
		Role  string           `json:"role"`
		Parts []map[string]any `json:"parts"`
	}

	sysText := req.SystemPrompt
	callNamesByID := map[string]string{}
	contents := make([]geminiContent, 0, len(req.Messages))

	appendUserParts := func(parts []map[string]any) {
		if len(contents) > 0 && contents[len(contents)-1].Role == "user" {
			contents[len(contents)-1].Parts = append(contents[len(contents)-1].Parts, parts...)
			return
		}
		contents = append(contents, geminiContent{Role: "user", Parts: parts})
	}

	for i, m := range req.Messages {
		switch m.Role {
		case "system":
			if i == 0 && sysText == "" {
				sysText = m.Content
			}
		case "user":
			appendUserParts([]map[string]any{{"text": m.Content}})
		case "assistant":
			parts := make([]map[string]any, 0, 1+len(m.ToolCalls))
			if m.Content != "" {
				parts = append(parts, map[string]any{"text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				callNamesByID[tc.ID] = tc.Name
				parts = append(parts, map[string]any{
					"functionCall": map[string]any{
						"name": tc.Name,
						"args": parseJSONArgsOrEmpty(tc.Arguments),
					},
				})
			}
			if len(parts) == 0 {
				parts = append(parts, map[string]any{"text": ""})
			}
			contents = append(contents, geminiContent{Role: "model", Parts: parts})
		case "tool":
			fnName := m.ToolName
			if fnName == "" {
				fnName = callNamesByID[m.ToolCallID]
			}
			appendUserParts([]map[string]any{{
				"functionResponse": map[string]any{
					"name": fnName,
					"response": map[string]any{
						"output": m.Content,
					},
				},
			}})
		}
	}

	maxOut := resolveEffectiveMaxOutput(req)
	thinkingBudget := resolveGeminiThinkingBudget(req)

	genCfg := map[string]any{
		"maxOutputTokens": maxOut,
	}
	if thinkingBudget > 0 {
		genCfg["thinkingConfig"] = map[string]any{
			"thinkingBudget": thinkingBudget,
		}
	}

	payload := map[string]any{
		"contents":         contents,
		"generationConfig": genCfg,
	}
	if sysText != "" {
		payload["systemInstruction"] = map[string]any{
			"parts": []map[string]any{{"text": sysText}},
		}
	}
	if len(req.Tools) > 0 {
		decls := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			decls = append(decls, map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.Parameters,
			})
		}
		payload["tools"] = []map[string]any{{
			"functionDeclarations": decls,
		}}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, 0, err
	}
	if thinkingBudget == 0 && req.Pricing != nil && req.Pricing.ReasoningPer1M > 0 {
		thinkingBudget = maxOut
	}
	return raw, maxOut, thinkingBudget, nil
}

func (p *GeminiProvider) estimateWireBytes(req ProviderChatRequest) (int, error) {
	raw, _, _, err := p.buildWireBody(req)
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}

func (p *GeminiProvider) EstimateMaxBillableUnits(req ProviderChatRequest) (BillableUpperBound, error) {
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
		Source:             "google_gemini:gemini_generate_content:wire_bytes",
		BoundUnenforced:    !req.BudgetEnforced,
	}, nil
}

func (p *GeminiProvider) Chat(ctx context.Context, req ProviderChatRequest) (ProviderChatResponse, error) {
	raw, _, _, err := p.buildWireBody(req)
	if err != nil {
		return ProviderChatResponse{}, err
	}
	modelID := strings.TrimPrefix(strings.TrimSpace(req.Model.Model), "models/")
	if modelID == "" {
		return ProviderChatResponse{}, fmt.Errorf("gemini model ID is empty")
	}
	targetURL := p.endpoint("/models/" + url.PathEscape(modelID) + ":generateContent")
	body, err := p.postJSON(ctx, targetURL, raw, p.headers())
	if err != nil {
		return ProviderChatResponse{}, err
	}

	usage := types.TokenUsage{Calls: 1}
	var parsed struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text         string `json:"text"`
					Thought      bool   `json:"thought"`
					FunctionCall *struct {
						ID   string         `json:"id"`
						Name string         `json:"name"`
						Args map[string]any `json:"args"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		PromptFeedback *struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
		UsageMetadata *struct {
			PromptTokenCount        int `json:"promptTokenCount"`
			CandidatesTokenCount    int `json:"candidatesTokenCount"`
			CachedContentTokenCount int `json:"cachedContentTokenCount"`
			ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
			TotalTokenCount         int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderChatResponse{}, fmt.Errorf("decode %s generateContent response: %w", p.name, err)
	}
	if parsed.UsageMetadata != nil {
		usage.PromptTokens = parsed.UsageMetadata.PromptTokenCount
		usage.CompletionTokens = parsed.UsageMetadata.CandidatesTokenCount
		usage.CacheReadTokens = parsed.UsageMetadata.CachedContentTokenCount
		usage.ReasoningTokens = parsed.UsageMetadata.ThoughtsTokenCount
		usage.TotalTokens = parsed.UsageMetadata.TotalTokenCount
		if usage.TotalTokens == 0 {
			usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens + usage.ReasoningTokens
		}
		usage.ReportedCalls = 1
		usage.UsageComplete = true
	}
	if len(parsed.Candidates) == 0 {
		block := ""
		if parsed.PromptFeedback != nil && parsed.PromptFeedback.BlockReason != "" {
			block = " (blockReason=" + parsed.PromptFeedback.BlockReason + ")"
		}
		return ProviderChatResponse{}, fmt.Errorf("empty candidates from %s generateContent%s", p.name, block)
	}

	cand := parsed.Candidates[0]
	var textParts []string
	var calls []CanonicalToolCall
	for _, part := range cand.Content.Parts {
		if part.FunctionCall != nil {
			callID := strings.TrimSpace(part.FunctionCall.ID)
			if callID == "" {
				callID = fmt.Sprintf("gemini_call_%d", len(calls)+1)
			}
			argBytes, _ := json.Marshal(part.FunctionCall.Args)
			if len(argBytes) == 0 || string(argBytes) == "null" {
				argBytes = []byte("{}")
			}
			calls = append(calls, CanonicalToolCall{
				ID:        callID,
				Name:      part.FunctionCall.Name,
				Arguments: string(argBytes),
			})
			continue
		}
		if !part.Thought && part.Text != "" {
			textParts = append(textParts, part.Text)
		}
	}
	return ProviderChatResponse{
		AssistantText:   strings.Join(textParts, "\n"),
		ToolCalls:       calls,
		Usage:           usage,
		RawFinishReason: cand.FinishReason,
	}, nil
}
