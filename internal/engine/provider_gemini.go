package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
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

const maxGeminiModelPages = 20

func supportsGeminiGenerateContent(methods []string) bool {
	if len(methods) == 0 {
		// Backward-compatible fallback for minimal mocks that omit supportedGenerationMethods.
		return true
	}
	for _, method := range methods {
		if strings.TrimSpace(method) == "generateContent" {
			return true
		}
	}
	return false
}

func (p *GeminiProvider) DiscoverModels(ctx context.Context) ([]string, error) {
	baseEndpoint, err := url.Parse(p.endpoint("/models"))
	if err != nil {
		return nil, fmt.Errorf("invalid /v1beta/models endpoint: %w", err)
	}

	headers := p.headers()
	seenTokens := make(map[string]bool)
	seenModels := make(map[string]struct{})
	models := make([]string, 0)
	pageToken := ""

	for page := 0; page < maxGeminiModelPages; page++ {
		pageURL := *baseEndpoint
		q := pageURL.Query()
		q.Set("pageSize", "100")
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		} else {
			q.Del("pageToken")
		}
		pageURL.RawQuery = q.Encode()

		body, err := p.probeGet(ctx, pageURL.String(), headers)
		if err != nil {
			return nil, err
		}
		var parsed struct {
			Models []struct {
				Name                       string   `json:"name"`
				SupportedGenerationMethods []string `json:"supportedGenerationMethods"`
			} `json:"models"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("parse /v1beta/models warning: %w", err)
		}
		for _, m := range parsed.Models {
			if !supportsGeminiGenerateContent(m.SupportedGenerationMethods) {
				continue
			}
			name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m.Name), "models/"))
			if name == "" {
				continue
			}
			if _, dup := seenModels[name]; dup {
				continue
			}
			seenModels[name] = struct{}{}
			models = append(models, name)
		}

		nextToken := strings.TrimSpace(parsed.NextPageToken)
		if nextToken == "" || seenTokens[nextToken] {
			break
		}
		seenTokens[nextToken] = true
		pageToken = nextToken
	}

	sort.Strings(models)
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

// geminiThinkingSpec describes Google Gemini's documented per-model
// generationConfig.thinkingConfig.thinkingBudget capabilities and billing bounds.
// Google documents positive thinkingBudget as a target/guidance budget up to
// maxBudget, whereas thinkingBudget = 0 disables thinking on models with canDisable.
type geminiThinkingSpec struct {
	known            bool // model is explicitly allowlisted with documented thinkingBudget semantics
	supportsBudget   bool // model accepts thinkingConfig.thinkingBudget on the wire
	canDisable       bool // model supports thinkingConfig.thinkingBudget = 0 to disable thinking
	minPositive      int  // minimum positive thinkingBudget accepted by the model
	maxBudget        int  // independently documented maximum thinking token bound for the model
	defaultBudgetCap int  // bounded positive wire target under BudgetEnforced when effort is unset and !canDisable
}

// geminiThinkingSpecs is an explicit allowlist of official Gemini model IDs whose
// thinkingBudget semantics and maximum thinking-token bounds are documented.
// Prefix wildcards are intentionally disallowed so unrecognized variants fail closed.
var geminiThinkingSpecs = map[string]geminiThinkingSpec{
	"gemini-2.5-flash": {
		known:          true,
		supportsBudget: true,
		canDisable:     true,
		minPositive:    1,
		maxBudget:      24576,
	},
	"gemini-2.5-flash-preview-05-20": {
		known:          true,
		supportsBudget: true,
		canDisable:     true,
		minPositive:    1,
		maxBudget:      24576,
	},
	"gemini-2.5-flash-lite": {
		known:          true,
		supportsBudget: true,
		canDisable:     true,
		minPositive:    512,
		maxBudget:      24576,
	},
	"gemini-2.5-flash-lite-preview-06-17": {
		known:          true,
		supportsBudget: true,
		canDisable:     true,
		minPositive:    512,
		maxBudget:      24576,
	},
	"gemini-2.5-pro": {
		known:            true,
		supportsBudget:   true,
		canDisable:       false,
		minPositive:      128,
		maxBudget:        32768,
		defaultBudgetCap: 1024,
	},
	"gemini-2.5-pro-preview-06-05": {
		known:            true,
		supportsBudget:   true,
		canDisable:       false,
		minPositive:      128,
		maxBudget:        32768,
		defaultBudgetCap: 1024,
	},
	"gemini-2.5-pro-preview-05-06": {
		known:            true,
		supportsBudget:   true,
		canDisable:       false,
		minPositive:      128,
		maxBudget:        32768,
		defaultBudgetCap: 1024,
	},
}

func lookupGeminiThinkingSpec(modelID string) geminiThinkingSpec {
	m := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(modelID)), "models/")
	if spec, ok := geminiThinkingSpecs[m]; ok {
		return spec
	}
	// Includes gemini-3*, gemini-2.0-flash-thinking*, and any undocumented variant even under
	// a Gemini 2.5 prefix whose thinkingBudget / thinking-disable behavior is unestablished.
	return geminiThinkingSpec{known: false}
}

// resolveGeminiThinkingConfig resolves (wireThinkingBudget, reservedMaxReason, emitThinkingConfig, err)
// for Gemini's generationConfig.thinkingConfig. Under active BudgetEnforced, only explicitly
// allowlisted models with documented bounds are permitted: thinkingBudget=0 on canDisable models
// disables thinking and reserves 0 reasoning tokens, while any enabled thinking emits the requested
// thinkingBudget on the wire and reserves against the model's documented maximum (spec.maxBudget).
func resolveGeminiThinkingConfig(req ProviderChatRequest) (int, int, bool, error) {
	spec := lookupGeminiThinkingSpec(req.Model.Model)
	effort := strings.ToLower(strings.TrimSpace(req.Model.ReasoningEffort))

	reservedForEnabled := func(wireBudget int) int {
		if spec.known && spec.supportsBudget && spec.maxBudget > wireBudget {
			return spec.maxBudget
		}
		return wireBudget
	}

	if req.MaxReasoningTokens < 0 {
		if req.BudgetEnforced {
			return 0, 0, false, fmt.Errorf("%w: negative max reasoning tokens (%d) is unbounded under active cost budget", ErrUnboundedBillableRequest, req.MaxReasoningTokens)
		}
		if spec.known && spec.supportsBudget {
			return 0, spec.maxBudget, false, nil
		}
		return 0, 0, false, nil
	}
	if req.MaxReasoningTokens > 0 {
		if req.BudgetEnforced {
			if !spec.known || !spec.supportsBudget {
				return 0, 0, false, fmt.Errorf("%w: gemini model %q is not an explicitly supported model with documented thinkingBudget bounds under active cost budget", ErrUnboundedBillableRequest, req.Model.Model)
			}
			if req.MaxReasoningTokens < spec.minPositive || req.MaxReasoningTokens > spec.maxBudget {
				return 0, 0, false, fmt.Errorf("%w: gemini model %q does not support thinkingBudget=%d (supported range [%d, %d])", ErrUnboundedBillableRequest, req.Model.Model, req.MaxReasoningTokens, spec.minPositive, spec.maxBudget)
			}
			return req.MaxReasoningTokens, spec.maxBudget, true, nil
		}
		return req.MaxReasoningTokens, reservedForEnabled(req.MaxReasoningTokens), true, nil
	}

	mapped := 0
	switch effort {
	case "low":
		mapped = 1024
	case "medium":
		mapped = 4096
	case "high":
		mapped = 8192
	case "xhigh":
		mapped = 16384
	case "", "none":
		mapped = 0
	default:
		if req.BudgetEnforced {
			return 0, 0, false, fmt.Errorf("%w: unsupported gemini reasoning_effort %q under active cost budget", ErrUnboundedBillableRequest, req.Model.ReasoningEffort)
		}
		if spec.known && spec.supportsBudget {
			return 0, spec.maxBudget, false, nil
		}
		return 0, 0, false, nil
	}

	if mapped > 0 {
		if req.BudgetEnforced {
			if !spec.known || !spec.supportsBudget {
				return 0, 0, false, fmt.Errorf("%w: gemini model %q is not an explicitly supported model with documented thinkingBudget bounds under active cost budget", ErrUnboundedBillableRequest, req.Model.Model)
			}
			if mapped < spec.minPositive || mapped > spec.maxBudget {
				return 0, 0, false, fmt.Errorf("%w: gemini model %q does not support thinkingBudget=%d (supported range [%d, %d])", ErrUnboundedBillableRequest, req.Model.Model, mapped, spec.minPositive, spec.maxBudget)
			}
			return mapped, spec.maxBudget, true, nil
		}
		return mapped, reservedForEnabled(mapped), true, nil
	}

	// effort is "" or "none" (mapped == 0).
	if req.BudgetEnforced {
		if !spec.known || !spec.supportsBudget {
			return 0, 0, false, fmt.Errorf("%w: gemini model %q is not an explicitly supported model with documented thinking-token bounds under active cost budget", ErrUnboundedBillableRequest, req.Model.Model)
		}
		if effort == "none" {
			if !spec.canDisable {
				return 0, 0, false, fmt.Errorf("%w: gemini model %q cannot disable thinking (thinkingBudget=0 unsupported) under active cost budget", ErrUnboundedBillableRequest, req.Model.Model)
			}
			return 0, 0, true, nil
		}
		// effort == "" (unset) under active cost budget: disable thinking when model supports 0,
		// otherwise emit the documented positive default target on the wire while reserving against spec.maxBudget.
		if spec.canDisable {
			return 0, 0, true, nil
		}
		if spec.defaultBudgetCap >= spec.minPositive && spec.defaultBudgetCap <= spec.maxBudget {
			return spec.defaultBudgetCap, spec.maxBudget, true, nil
		}
		return 0, 0, false, fmt.Errorf("%w: gemini model %q has no bounded default thinkingBudget under active cost budget", ErrUnboundedBillableRequest, req.Model.Model)
	}

	// Unenforced path: explicitly disable thinking only on models documented to support 0.
	if effort == "none" && spec.known && spec.canDisable {
		return 0, 0, true, nil
	}
	if spec.known && spec.supportsBudget {
		return 0, spec.maxBudget, false, nil
	}
	return 0, 0, false, nil
}

func (p *GeminiProvider) buildWireBodyWithBounds(req ProviderChatRequest) ([]byte, int, int, int, error) {
	dialect := strings.ToLower(strings.TrimSpace(req.Dialect))
	if dialect == "" {
		dialect = p.resolveDialect(req.Model)
	}
	if dialect != config.APIFormatGeminiGenerateContent {
		return nil, 0, 0, 0, fmt.Errorf("google_gemini provider %q does not support api_format %q", p.name, dialect)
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
	thinkingBudget, reservedMaxReason, emitThinking, err := resolveGeminiThinkingConfig(req)
	if err != nil {
		return nil, 0, 0, 0, err
	}

	genCfg := map[string]any{
		"maxOutputTokens": maxOut,
	}
	if emitThinking {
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
		return nil, 0, 0, 0, err
	}
	return raw, maxOut, thinkingBudget, reservedMaxReason, nil
}

func (p *GeminiProvider) buildWireBody(req ProviderChatRequest) ([]byte, int, int, error) {
	raw, maxOut, thinkingBudget, _, err := p.buildWireBodyWithBounds(req)
	return raw, maxOut, thinkingBudget, err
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
	raw, maxOut, _, reservedMaxReason, err := p.buildWireBodyWithBounds(req)
	if err != nil {
		return BillableUpperBound{}, err
	}
	var pricing types.ModelPricing
	if req.Pricing != nil {
		pricing = EffectiveModelPricing(*req.Pricing, true)
	}
	maxCost := ComputeMaxCostUSD(len(raw), maxOut, reservedMaxReason, pricing, p.billingOverheadMultiplier, p.billingMaxInputOverheadTokens)
	return BillableUpperBound{
		MaxInputTokens:     len(raw),
		MaxOutputTokens:    maxOut,
		MaxReasoningTokens: reservedMaxReason,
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
