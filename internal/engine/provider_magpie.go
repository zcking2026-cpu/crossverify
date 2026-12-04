package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

// MagpieProvider implements ProviderAdapter for Magpie multi-dialect gateway endpoints,
// supporting openai_chat (/chat/completions) and anthropic_messages (/messages).
type MagpieProvider struct {
	baseProvider
}

func NewMagpieProvider(name string, cfg config.ProviderConfig) *MagpieProvider {
	return &MagpieProvider{
		baseProvider: newBaseProvider(name, config.ProviderTypeMagpie, cfg),
	}
}

func (p *MagpieProvider) openAIHeaders() map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if p.apiKey != "" {
		h["Authorization"] = "Bearer " + p.apiKey
	}
	return h
}

func (p *MagpieProvider) anthropicHeaders() map[string]string {
	h := map[string]string{
		"Content-Type":      "application/json",
		"anthropic-version": anthropicAPIVersion,
	}
	if p.apiKey != "" {
		h["x-api-key"] = p.apiKey
	}
	return h
}

func (p *MagpieProvider) DiscoverModels(ctx context.Context) ([]string, error) {
	body, err := p.probeGet(ctx, p.baseURL+"/models", p.openAIHeaders())
	if err != nil {
		return nil, err
	}
	return parseOpenAIModelsList(body)
}

func (p *MagpieProvider) Health(ctx context.Context) EngineHealth {
	models, err := p.DiscoverModels(ctx)
	if err != nil {
		var pe *ProviderError
		if errors.As(err, &pe) && pe.HTTPStatus == 0 && pe.Code == "transport_error" {
			return EngineHealth{Reachable: false, Error: fmt.Sprintf("cannot reach magpie gateway at %s: %v", p.baseURL, err)}
		}
		if strings.Contains(err.Error(), "parse /models") {
			return EngineHealth{Reachable: true, Error: err.Error()}
		}
		return EngineHealth{Reachable: false, Error: err.Error()}
	}
	return EngineHealth{Reachable: true, AvailableModels: models}
}

func (p *MagpieProvider) buildWireBody(req ProviderChatRequest) ([]byte, string, int, int, error) {
	dialect := strings.ToLower(strings.TrimSpace(req.Dialect))
	if dialect == "" {
		dialect = p.resolveDialect(req.Model)
	}
	switch dialect {
	case config.APIFormatAnthropicMessages:
		raw, maxOut, maxReason, err := buildAnthropicMessagesBody(req, false, p.recipientIdentityForRequest(req, dialect))
		return raw, dialect, maxOut, maxReason, err
	case config.APIFormatOpenAIChat:
		maxOut := resolveEffectiveMaxOutput(req)
		maxReason := req.MaxReasoningTokens
		if maxReason == 0 && req.Pricing != nil && req.Pricing.ReasoningPer1M > 0 {
			maxReason = maxOut
		}
		raw, err := buildOpenAIChatBody(req, maxOut, false)
		return raw, dialect, maxOut, maxReason, err
	default:
		return nil, dialect, 0, 0, fmt.Errorf("magpie provider %q does not support api_format %q", p.name, dialect)
	}
}

func (p *MagpieProvider) estimateWireBytes(req ProviderChatRequest) (int, error) {
	raw, _, _, _, err := p.buildWireBody(req)
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}

func (p *MagpieProvider) EstimateMaxBillableUnits(req ProviderChatRequest) (BillableUpperBound, error) {
	if req.BudgetEnforced {
		if req.Pricing == nil {
			return BillableUpperBound{}, ErrUnknownModelPricing
		}
		if math.IsNaN(p.billingOverheadMultiplier) || math.IsInf(p.billingOverheadMultiplier, 0) || p.billingOverheadMultiplier < 1.0 {
			return BillableUpperBound{}, fmt.Errorf("%w: provider %q requires finite billing_overhead_multiplier >= 1.0", ErrUnboundedGatewayBilling, p.name)
		}
	}
	raw, dialect, maxOut, maxReason, err := p.buildWireBody(req)
	if err != nil {
		return BillableUpperBound{}, err
	}
	var pricing types.ModelPricing
	if req.Pricing != nil {
		pricing = *req.Pricing
	}
	effMult := p.billingOverheadMultiplier
	if math.IsNaN(effMult) || math.IsInf(effMult, 0) || effMult < 1.0 {
		effMult = 1.0
	}
	src := fmt.Sprintf("magpie:%s:wire_bytes", dialect)
	maxCost := ComputeMaxCostUSD(len(raw), maxOut, maxReason, pricing, effMult, p.billingMaxInputOverheadTokens)
	return BillableUpperBound{
		MaxInputTokens:     len(raw),
		MaxOutputTokens:    maxOut,
		MaxReasoningTokens: maxReason,
		MaxCostUSD:         maxCost,
		Pricing:            pricing,
		Source:             src,
		BoundUnenforced:    !req.BudgetEnforced,
	}, nil
}

func (p *MagpieProvider) Chat(ctx context.Context, req ProviderChatRequest) (ProviderChatResponse, error) {
	raw, dialect, _, _, err := p.buildWireBody(req)
	if err != nil {
		return ProviderChatResponse{}, err
	}
	if dialect == config.APIFormatAnthropicMessages {
		body, err := p.postJSON(ctx, p.baseURL+"/messages", raw, p.anthropicHeaders())
		if err != nil {
			return ProviderChatResponse{}, err
		}
		return parseAnthropicMessagesResponse(p.name, p.recipientIdentityForRequest(req, dialect), body)
	}
	body, err := p.postJSON(ctx, p.baseURL+"/chat/completions", raw, p.openAIHeaders())
	if err != nil {
		return ProviderChatResponse{}, err
	}
	return parseOpenAIChatResponse(p.name, body)
}
