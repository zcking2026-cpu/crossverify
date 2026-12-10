package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// ErrBeforeSendAborted is returned when RoundRequest.BeforeSend rejects an
// outbound provider call immediately before transmission (for example, due to
// live workspace policy drift). It is terminal, non-retryable, and ineligible
// for provider failover.
var ErrBeforeSendAborted = errors.New("outbound provider send aborted by BeforeSend policy check")

// ErrModelCallCapReached is returned from BeforeSend when a request-scoped
// MaxModelCalls ceiling has been exhausted across concurrent workers, retries,
// failover attempts, repair turns, and rebuttals.
var ErrModelCallCapReached = errors.New("request max_model_calls ceiling reached")

type ProgressCallback func(snap types.ProgressSnapshot)

type EngineHealth struct {
	Reachable       bool     `json:"reachable"`
	AvailableModels []string `json:"available_models,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// TurnValidationInput provides the caller-supplied post-turn validator with
// server-observed tool evidence and execution telemetry for a candidate final turn.
type TurnValidationInput struct {
	AuditID           string
	AttemptID         string
	Round             int
	ReviewerAlias     string
	CandidateIndex    int
	Turn              int
	MaxTurns          int
	RawAssistantText  string
	Evidence          []types.FileEvidence
	StagedPaths       []string
	StagedDigests     []types.StagedEvidenceDigest
	ExecutedCmds      []types.ExecutedCommandResult
	CarriedFailedCmds []types.ExecutedCommandResult
	BudgetExhausted   bool
}

// TurnValidationResult tells the engine whether to accept the turn, return a
// corrective retry prompt to the model, or fail fatally.
type TurnValidationResult struct {
	Accepted            bool
	RetryPrompt         string
	AllowRule1ReadTools bool
	CitedWorkspacePaths []string
	FatalErr            error
}

// PostTurnValidator validates a model's non-tool-call output without coupling
// the engine package to gate policy internals.
type PostTurnValidator func(in TurnValidationInput) TurnValidationResult

type RoundRequest struct {
	AuditID               string
	AttemptID             string
	Round                 int
	ReviewerAlias         string
	AuditType             types.AuditType
	DeliveryMode          types.DeliveryMode
	Target                types.ModelConfig
	FallbackTargets       []types.ModelConfig
	AllowFailover         bool
	Sandbox               *sandbox.Sandbox
	SystemPrompt          string
	UserPrompt            string
	PriorTranscript       []byte
	PriorDialect          string
	PriorRecipientBinding *types.TranscriptRecipientBinding
	PriorFailedCommands   []types.ExecutedCommandResult
	ColdStart             bool
	TriageOnly            bool
	DisableTools          bool
	// BeforeSend, when non-nil, is invoked immediately before every outbound
	// ProviderAdapter.Chat call (every turn, transient retry, and failover
	// candidate). Returning a non-nil error aborts the round fail-closed
	// without transmitting, without retrying or failing over, and releases
	// any budget reservation held for that aborted send.
	BeforeSend            func(ctx context.Context) error
	MaxTurns              int
	SoftContextBytes      int
	HardContextBytes      int
	EgressPolicy          *config.EgressPolicy
	CostLedger            *CostLedger
	SecondaryCostLedger   *CostLedger
	AdditionalCostLedgers []*CostLedger
	Validator             PostTurnValidator
	IsCancelled           func() bool
}

type RoundOutcome struct {
	WinningCandidateIndex  int
	FinalTurn              int
	RawAssistantText       string
	UsedModel              types.ModelConfig
	RecipientIdentity      types.RecipientIdentity
	Transcript             []byte
	TranscriptSHA256       string
	Dialect                string
	TurnsUsed              int
	BudgetExhausted        bool
	ToolCalls              []types.ToolCallRecord
	InspectedEvidence      []types.FileEvidence
	InspectedStagedPaths   []string
	InspectedStagedDigests []types.StagedEvidenceDigest
	CitedWorkspacePaths    []string
	ExecutedCmds           []types.ExecutedCommandResult
	CarriedFailedCmds      []types.ExecutedCommandResult
	Attempts               []types.AttemptTelemetry
	Warnings               []string
	DurationMs             int64
}

// ReviewerEngine is the pluggable V1/V2 backend boundary (multi-provider / magpie-api / native-cli).
type ReviewerEngine interface {
	Kind() string
	Health(ctx context.Context) EngineHealth
	RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error)
}

// ProviderRegistry stores and resolves named ProviderAdapter instances.
type ProviderRegistry struct {
	mu        sync.RWMutex
	providers map[string]ProviderAdapter
}

func NewProviderRegistry() *ProviderRegistry {
	return &ProviderRegistry{providers: map[string]ProviderAdapter{}}
}

func (pr *ProviderRegistry) RegisterProvider(adapter ProviderAdapter) {
	if pr == nil || adapter == nil {
		return
	}
	name := strings.TrimSpace(adapter.Name())
	if name == "" {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.providers == nil {
		pr.providers = map[string]ProviderAdapter{}
	}
	pr.providers[name] = adapter
}

func (pr *ProviderRegistry) GetProvider(name string) (ProviderAdapter, error) {
	if pr == nil {
		return nil, fmt.Errorf("provider registry is nil")
	}
	q := strings.TrimSpace(name)
	if q == "" {
		return nil, fmt.Errorf("provider name is empty")
	}
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	if p, ok := pr.providers[q]; ok {
		return p, nil
	}
	for k, p := range pr.providers {
		if strings.EqualFold(k, q) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("provider %q is not registered", name)
}

func (pr *ProviderRegistry) ResolveForModel(cfg *config.Config, m types.ModelConfig) (ProviderAdapter, error) {
	if pr == nil {
		return nil, fmt.Errorf("provider registry is nil")
	}
	provName := strings.TrimSpace(m.Provider)
	if provName == "" {
		eng := strings.TrimSpace(m.Engine)
		if eng == "" || eng == "magpie-api" || eng == config.ProviderTypeMagpie {
			provName = config.ProviderTypeMagpie
		} else {
			provName = eng
		}
	}
	if p, err := pr.GetProvider(provName); err == nil {
		return p, nil
	}
	if cfg == nil {
		return nil, fmt.Errorf("provider %q for model %q is not registered", provName, m.Alias)
	}
	resolvedName, provCfg, err := cfg.ResolveModelProvider(m)
	if err != nil {
		return nil, err
	}
	if p, err := pr.GetProvider(resolvedName); err == nil {
		return p, nil
	}
	adapter, err := NewProviderAdapter(resolvedName, provCfg)
	if err != nil {
		return nil, err
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.providers == nil {
		pr.providers = map[string]ProviderAdapter{}
	}
	if existing, ok := pr.providers[resolvedName]; ok {
		return existing, nil
	}
	pr.providers[resolvedName] = adapter
	return adapter, nil
}

func (pr *ProviderRegistry) ListProviders() []ProviderAdapter {
	if pr == nil {
		return nil
	}
	pr.mu.RLock()
	names := make([]string, 0, len(pr.providers))
	for k := range pr.providers {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]ProviderAdapter, 0, len(names))
	for _, k := range names {
		out = append(out, pr.providers[k])
	}
	pr.mu.RUnlock()
	return out
}

func (pr *ProviderRegistry) HealthAll(ctx context.Context) []types.ProviderStatusInfo {
	adapters := pr.ListProviders()
	if len(adapters) == 0 {
		return nil
	}
	statuses := make([]types.ProviderStatusInfo, len(adapters))
	var wg sync.WaitGroup
	for i, adapter := range adapters {
		wg.Add(1)
		go func(idx int, a ProviderAdapter) {
			defer wg.Done()
			h := a.Health(ctx)
			statuses[idx] = types.ProviderStatusInfo{
				Name:         a.Name(),
				Type:         a.Type(),
				BaseURL:      a.BaseURL(),
				IsExternal:   a.IsExternal(),
				Reachable:    h.Reachable,
				Error:        h.Error,
				CircuitState: a.CircuitState(),
				Models:       h.AvailableModels,
			}
		}(i, adapter)
	}
	wg.Wait()
	return statuses
}

func (pr *ProviderRegistry) seedFromConfig(cfg *config.Config) {
	if pr == nil || cfg == nil {
		return
	}
	for name, pcfg := range cfg.Providers {
		if _, err := pr.GetProvider(name); err == nil {
			continue
		}
		if adapter, err := NewProviderAdapter(name, pcfg); err == nil {
			pr.RegisterProvider(adapter)
		}
	}
	if _, err := pr.GetProvider(config.ProviderTypeMagpie); err != nil {
		magCfg := config.ProviderConfig{
			Type:                  config.ProviderTypeMagpie,
			BaseURL:               cfg.Magpie.BaseURL,
			APIKey:                cfg.Magpie.APIKey,
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: cfg.Magpie.RequestTimeoutSeconds,
		}
		if adapter, err := NewProviderAdapter(config.ProviderTypeMagpie, magCfg); err == nil {
			pr.RegisterProvider(adapter)
		}
	}
}

type Registry struct {
	mu        sync.RWMutex
	engines   map[string]ReviewerEngine
	providers *ProviderRegistry
}

func NewRegistry() *Registry {
	return &Registry{
		engines:   map[string]ReviewerEngine{},
		providers: NewProviderRegistry(),
	}
}

func (r *Registry) providerReg() *ProviderRegistry {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.providers == nil {
		r.providers = NewProviderRegistry()
	}
	return r.providers
}

func (r *Registry) Providers() *ProviderRegistry {
	return r.providerReg()
}

func (r *Registry) Register(eng ReviewerEngine) {
	if eng == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.engines == nil {
		r.engines = map[string]ReviewerEngine{}
	}
	r.engines[eng.Kind()] = eng
}

func (r *Registry) RegisterAlias(kind string, eng ReviewerEngine) {
	if eng == nil || strings.TrimSpace(kind) == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.engines == nil {
		r.engines = map[string]ReviewerEngine{}
	}
	r.engines[strings.TrimSpace(kind)] = eng
}

func (r *Registry) Get(kind string) (ReviewerEngine, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	eng, ok := r.engines[kind]
	if !ok {
		return nil, fmt.Errorf("reviewer engine %q is not registered", kind)
	}
	return eng, nil
}

func (r *Registry) RegisterProvider(adapter ProviderAdapter) {
	r.providerReg().RegisterProvider(adapter)
}

func (r *Registry) GetProvider(name string) (ProviderAdapter, error) {
	return r.providerReg().GetProvider(name)
}

func (r *Registry) ResolveForModel(cfg *config.Config, m types.ModelConfig) (ProviderAdapter, error) {
	return r.providerReg().ResolveForModel(cfg, m)
}

func (r *Registry) ListProviders() []ProviderAdapter {
	return r.providerReg().ListProviders()
}

func (r *Registry) HealthAll(ctx context.Context) []types.ProviderStatusInfo {
	return r.providerReg().HealthAll(ctx)
}
