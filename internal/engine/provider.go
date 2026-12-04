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
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	defaultMaxOutputTokens   = 8192
	maxErrorBodySnippetBytes = 4096
	maxResponseBodyBytes     = 8 * 1024 * 1024
)

type BillableUpperBound struct {
	MaxInputTokens     int
	MaxOutputTokens    int
	MaxReasoningTokens int
	MaxCostUSD         float64
	Pricing            types.ModelPricing
	Source             string
	BoundUnenforced    bool
}

type ProviderChatRequest struct {
	Model              types.ModelConfig
	Dialect            string
	SystemPrompt       string
	Messages           []CanonicalMessage
	Tools              []ToolDef
	MaxOutputTokens    int
	MaxReasoningTokens int
	BudgetEnforced     bool
	Pricing            *types.ModelPricing
}

type ProviderChatResponse struct {
	AssistantText   string
	ToolCalls       []CanonicalToolCall
	NativeThinking  *ProviderNativeBlocks
	Usage           types.TokenUsage
	RawFinishReason string
}

type ProviderError struct {
	Provider         string
	Code             string
	HTTPStatus       int
	RetryAfter       time.Duration
	Retryable        bool
	FailoverEligible bool
	BodySnippet      string
	Err              error
}

func (e *ProviderError) Error() string {
	if e == nil {
		return ""
	}
	var parts []string
	if e.Provider != "" {
		parts = append(parts, fmt.Sprintf("provider %s", e.Provider))
	}
	if e.HTTPStatus > 0 {
		parts = append(parts, fmt.Sprintf("HTTP %d", e.HTTPStatus))
	} else if e.Code != "" {
		parts = append(parts, e.Code)
	}
	msg := strings.Join(parts, " ")
	if msg == "" {
		msg = "provider error"
	}
	if e.BodySnippet != "" {
		return msg + ": " + e.BodySnippet
	}
	if e.Err != nil {
		scrubbed, _ := sandbox.RedactSecrets(e.Err.Error())
		return msg + ": " + scrubbed
	}
	return msg
}

func (e *ProviderError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// SanitizeErrorSnippet redacts secrets and caps error body text to 4096 UTF-8 bytes.
func SanitizeErrorSnippet(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	bounded := trimUTF8(string(raw), 64*1024)
	scrubbed, _ := sandbox.RedactSecrets(bounded)
	return trimUTF8(strings.TrimSpace(scrubbed), maxErrorBodySnippetBytes)
}

type ProviderAdapter interface {
	Name() string
	Type() string
	BaseURL() string
	IsExternal() bool
	CircuitState() string
	RecipientIdentity(model types.ModelConfig) types.RecipientIdentity
	EstimateMaxBillableUnits(req ProviderChatRequest) (BillableUpperBound, error)
	Health(ctx context.Context) EngineHealth
	DiscoverModels(ctx context.Context) ([]string, error)
	Chat(ctx context.Context, req ProviderChatRequest) (ProviderChatResponse, error)
}

type circuitBreakerProvider interface {
	circuitBreaker() *CircuitBreaker
}

type wireSizer interface {
	estimateWireBytes(req ProviderChatRequest) (int, error)
}

// NewProviderAdapter constructs one of the 5 concrete ProviderAdapter implementations
// from a resolved config.ProviderConfig.
func NewProviderAdapter(name string, cfg config.ProviderConfig) (ProviderAdapter, error) {
	pType := strings.TrimSpace(cfg.Type)
	if pType == "" {
		pType = strings.TrimSpace(name)
	}
	normType, err := config.ValidateProviderType(pType)
	if err != nil {
		return nil, err
	}
	switch normType {
	case config.ProviderTypeMagpie:
		return NewMagpieProvider(name, cfg), nil
	case config.ProviderTypeOpenAICompat:
		return NewOpenAICompatProvider(name, cfg), nil
	case config.ProviderTypeAnthropic:
		return NewAnthropicProvider(name, cfg), nil
	case config.ProviderTypeGoogleGemini:
		return NewGeminiProvider(name, cfg), nil
	case config.ProviderTypeOllama:
		return NewOllamaProvider(name, cfg), nil
	default:
		return nil, fmt.Errorf("unsupported provider type %q", normType)
	}
}

type baseProvider struct {
	name                          string
	provType                      string
	baseURL                       string
	apiKey                        string
	defaultAPIFormat              string
	routingIdentity               string
	billingOverheadMultiplier     float64
	billingMaxInputOverheadTokens int
	client                        *http.Client
	breaker                       *CircuitBreaker
	nowFn                         func() time.Time
}

func newBaseProvider(name, provType string, cfg config.ProviderConfig) baseProvider {
	if strings.TrimSpace(name) == "" {
		name = provType
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = config.DefaultBaseURLForProvider(provType)
	}
	apiFormat := strings.ToLower(strings.TrimSpace(cfg.APIFormat))
	if apiFormat == "" {
		apiFormat = config.DefaultAPIFormatForProvider(provType)
	}
	timeoutSec := cfg.RequestTimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 360
	}
	client := NewProviderHTTPClient(time.Duration(timeoutSec)*time.Second, nil, name, provType)
	return baseProvider{
		name:                          name,
		provType:                      provType,
		baseURL:                       baseURL,
		apiKey:                        strings.TrimSpace(cfg.APIKey),
		defaultAPIFormat:              apiFormat,
		routingIdentity:               strings.TrimSpace(cfg.RoutingIdentity),
		billingOverheadMultiplier:     cfg.BillingOverheadMultiplier,
		billingMaxInputOverheadTokens: cfg.BillingMaxInputOverheadTokens,
		client:                        client,
		breaker:                       NewCircuitBreaker(defaultCircuitFailureThreshold, defaultCircuitCooldown, time.Now),
		nowFn:                         time.Now,
	}
}

func (bp *baseProvider) Name() string          { return bp.name }
func (bp *baseProvider) Type() string          { return bp.provType }
func (bp *baseProvider) BaseURL() string       { return bp.baseURL }
func (bp *baseProvider) IsExternal() bool      { return !IsLoopbackURL(bp.baseURL) }
func (bp *baseProvider) CircuitState() string  { return bp.breaker.State() }
func (bp *baseProvider) circuitBreaker() *CircuitBreaker {
	return bp.breaker
}

func (bp *baseProvider) resolveDialect(model types.ModelConfig) string {
	if d := strings.ToLower(strings.TrimSpace(model.APIFormat)); d != "" {
		return d
	}
	if bp.defaultAPIFormat != "" {
		return bp.defaultAPIFormat
	}
	return config.DefaultAPIFormatForProvider(bp.provType)
}

func (bp *baseProvider) RecipientIdentity(model types.ModelConfig) types.RecipientIdentity {
	return types.RecipientIdentity{
		ProviderName:       bp.name,
		NormalizedEndpoint: types.NormalizeEndpointURL(bp.baseURL),
		RoutingIdentity:    bp.routingIdentity,
		CanonicalModelID:   strings.TrimSpace(model.Model),
		Dialect:            bp.resolveDialect(model),
	}
}

func (bp *baseProvider) recipientIdentityForRequest(req ProviderChatRequest, dialect string) types.RecipientIdentity {
	id := bp.RecipientIdentity(req.Model)
	if d := strings.ToLower(strings.TrimSpace(dialect)); d != "" {
		id.Dialect = d
	}
	return id
}

func (bp *baseProvider) doRequest(ctx context.Context, method, url string, rawBody []byte, headers map[string]string) ([]byte, error) {
	var bodyReader io.Reader
	if rawBody != nil {
		bodyReader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, &ProviderError{
			Provider: bp.name,
			Code:     "request_build_error",
			Err:      err,
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := bp.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectBlocked) {
			return nil, &ProviderError{
				Provider:         bp.name,
				Code:             "redirect_blocked",
				Retryable:        false,
				FailoverEligible: false,
				Err:              ErrRedirectBlocked,
			}
		}
		if errors.Is(err, ErrEgressPolicyDenied) {
			return nil, &ProviderError{
				Provider:         bp.name,
				Code:             "egress_denied",
				Retryable:        false,
				FailoverEligible: false,
				Err:              err,
			}
		}
		return nil, &ProviderError{
			Provider:         bp.name,
			Code:             "transport_error",
			Retryable:        isTransientHTTPRetryError(ctx, err),
			FailoverEligible: ctx.Err() == nil && !errors.Is(err, context.Canceled),
			Err:              err,
		}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, &ProviderError{
			Provider:         bp.name,
			Code:             "read_error",
			HTTPStatus:       resp.StatusCode,
			Retryable:        isTransientHTTPRetryError(ctx, readErr),
			FailoverEligible: ctx.Err() == nil && !errors.Is(readErr, context.Canceled),
			BodySnippet:      SanitizeErrorSnippet(body),
			Err:              readErr,
		}
	}
	if resp.StatusCode >= 400 {
		retryAfter, _ := ParseRetryAfter(resp.Header.Get("Retry-After"), bp.nowFn())
		return nil, &ProviderError{
			Provider:         bp.name,
			Code:             fmt.Sprintf("http_%d", resp.StatusCode),
			HTTPStatus:       resp.StatusCode,
			RetryAfter:       retryAfter,
			Retryable:        isTransientHTTPStatus(resp.StatusCode),
			FailoverEligible: resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden || resp.StatusCode >= 500,
			BodySnippet:      SanitizeErrorSnippet(body),
		}
	}
	return body, nil
}

func (bp *baseProvider) postJSON(ctx context.Context, url string, rawBody []byte, headers map[string]string) ([]byte, error) {
	return bp.doRequest(ctx, http.MethodPost, url, rawBody, headers)
}

func (bp *baseProvider) probeGet(ctx context.Context, url string, headers map[string]string) ([]byte, error) {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return bp.doRequest(pctx, http.MethodGet, url, nil, headers)
}

func parseJSONArgsOrEmpty(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

func normalizeToolArgsJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}"
	}
	return trimmed
}

func resolveEffectiveMaxOutput(req ProviderChatRequest) int {
	if req.MaxOutputTokens > 0 {
		return req.MaxOutputTokens
	}
	return defaultMaxOutputTokens
}

func extractTextFromOpenAIContent(v any) string {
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
