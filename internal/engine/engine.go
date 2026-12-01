package engine

import (
	"context"
	"fmt"
	"sync"

	"crossverify/internal/gate"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

type ProgressCallback func(snap types.ProgressSnapshot)

type EngineHealth struct {
	Reachable       bool     `json:"reachable"`
	AvailableModels []string `json:"available_models,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type RoundRequest struct {
	AuditID                string
	AuditType              types.AuditType
	Target                 types.ModelConfig
	FallbackTargets        []types.ModelConfig
	AllowFailover          bool
	Sandbox                *sandbox.Sandbox
	SystemPrompt           string
	UserPrompt             string
	PriorTranscript        []byte
	PriorDialect           string
	ColdStart              bool
	MaxTurns               int
	SubstantiveRound       int
	MaxRounds              int
	PriorFindings          []types.Finding
	PriorRequestedCommands []string
	HostCommandOutputs     []types.HostCommandOutput
	InlineRev              *types.InlineArtifactRev
	IsCancelled            func() bool
}

type RoundOutcome struct {
	Eval       gate.EvalOutput
	UsedModel  types.ModelConfig
	Transcript []byte
	Dialect    string
	TurnsUsed  int
	ToolCalls  []types.ToolCallRecord
}

// ReviewerEngine is the pluggable V1/V2 backend boundary (V1: magpie-api, V2: native-cli).
type ReviewerEngine interface {
	Kind() string
	Health(ctx context.Context) EngineHealth
	RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error)
}

type Registry struct {
	mu      sync.RWMutex
	engines map[string]ReviewerEngine
}

func NewRegistry() *Registry {
	return &Registry{engines: map[string]ReviewerEngine{}}
}

func (r *Registry) Register(eng ReviewerEngine) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.engines[eng.Kind()] = eng
}

func (r *Registry) Get(kind string) (ReviewerEngine, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	eng, ok := r.engines[kind]
	if !ok {
		return nil, fmt.Errorf("reviewer engine %q is not registered (V1 supports magpie-api)", kind)
	}
	return eng, nil
}
