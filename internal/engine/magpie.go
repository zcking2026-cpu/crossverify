package engine

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/prompts"
)

// MagpieAPIEngine is a backward-compatible ReviewerEngine wrapper over MultiProviderEngine
// and MagpieProvider for legacy callers constructing an engine from config.MagpieConfig.
type MagpieAPIEngine struct {
	cfg              config.MagpieConfig
	multi            *MultiProviderEngine
	adapter          *MagpieProvider
	client           *http.Client
	promptBuilder    *prompts.Builder
	maxHTTPRetries   int
	retryBackoffBase time.Duration

	// disablePriorCompactionForTest disables prior-round transcript compaction exclusively for
	// white-box warm-resume parity tests. Always false in production.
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
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = config.DefaultBaseURLForProvider(config.ProviderTypeMagpie)
	}
	provCfg := config.ProviderConfig{
		Type:                  config.ProviderTypeMagpie,
		BaseURL:               baseURL,
		APIKey:                cfg.APIKey,
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: timeout,
	}
	adapter := NewMagpieProvider(config.ProviderTypeMagpie, provCfg)
	reg := NewProviderRegistry()
	reg.RegisterProvider(adapter)

	runtimeCfg := config.DefaultConfig()
	runtimeCfg.Magpie = cfg
	runtimeCfg.Magpie.BaseURL = baseURL
	runtimeCfg.Magpie.RequestTimeoutSeconds = timeout
	runtimeCfg.Providers[config.ProviderTypeMagpie] = provCfg

	multi := NewMultiProviderEngineWithRegistry(runtimeCfg, reg, promptBuilder)
	return &MagpieAPIEngine{
		cfg:              runtimeCfg.Magpie,
		multi:            multi,
		adapter:          adapter,
		client:           adapter.client,
		promptBuilder:    promptBuilder,
		maxHTTPRetries:   2,
		retryBackoffBase: 2 * time.Second,
	}
}

func (m *MagpieAPIEngine) Kind() string {
	return "magpie-api"
}

func (m *MagpieAPIEngine) Health(ctx context.Context) EngineHealth {
	return m.adapter.Health(ctx)
}

func (m *MagpieAPIEngine) RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) {
	return m.multi.runRoundWithTuning(ctx, req, onProgress, runnerTuning{
		maxHTTPRetries:                m.maxHTTPRetries,
		retryBackoffBase:              m.retryBackoffBase,
		disablePriorCompactionForTest: m.disablePriorCompactionForTest,
	})
}

// doPostJSONWithRetry posts rawBody to url with bounded jittered retries using the
// configured Magpie HTTP client (preserved for white-box retry unit coverage).
func (m *MagpieAPIEngine) doPostJSONWithRetry(ctx context.Context, url string, rawBody []byte, headers map[string]string) ([]byte, error) {
	var body []byte
	_, err := DoWithRetryAndBreaker(ctx, RetryOptions{
		Provider:   config.ProviderTypeMagpie,
		MaxRetries: m.maxHTTPRetries,
		BaseDelay:  m.retryBackoffBase,
		MaxDelay:   30 * time.Second,
	}, func(callCtx context.Context) (ProviderChatResponse, error) {
		b, err := m.adapter.postJSON(callCtx, url, rawBody, headers)
		if err != nil {
			return ProviderChatResponse{}, err
		}
		body = b
		return ProviderChatResponse{}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("POST %s failed: %w", url, err)
	}
	return body, nil
}
