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
	DeliveryMode           types.DeliveryMode
	Target                 types.ModelConfig
	FallbackTargets        []types.ModelConfig
	AllowFailover          bool
	Sandbox                *sandbox.Sandbox
	SystemPrompt           string
	UserPrompt             string
	PriorTranscript        []byte
	PriorDialect           string
	ColdStart              bool
	TriageOnly             bool
	MaxTurns               int
	SoftContextBytes       int
	HardContextBytes       int
	SubstantiveRound       int
	MaxRounds              int
	PriorVerdict           types.Verdict
	PriorStage1Checks      []types.Stage1Check
	PriorFindings          []types.Finding
	PriorRequestedCommands []string
	PriorFailedCommands    []types.ExecutedCommandResult
	PriorUnchangedPaths      []string
	PriorUnchangedKnown      bool
	PriorVerifiedStage1      []types.VerifiedStage1Citation
	PriorVerifiedStage1Known bool
	TrustedCommands          map[string]types.VerifyCommand
	RequiredInspectPaths      []string
	WorkspaceChangedFiles     []string
	WorkspaceChangedKnown     bool
	WorkspaceDocsOnlyEligible bool
	WorkspaceNonDocModePaths  []string
	WorkspaceDirtyFiles       []string
	FilteredStagedFiles       []string
	CodeRevisionChanged       bool
	SubmittedOptionIDs        []string
	HostCommandOutputs     []types.HostCommandOutput
	InlineRev              *types.InlineArtifactRev
	IsCancelled            func() bool
}

type RoundOutcome struct {
	Eval                   gate.EvalOutput
	UsedModel              types.ModelConfig
	Transcript             []byte
	Dialect                string
	TurnsUsed              int
	ToolCalls              []types.ToolCallRecord
	InspectedEvidence      []types.FileEvidence
	InspectedStagedPaths   []string
	InspectedStagedDigests []types.StagedEvidenceDigest
	CitedWorkspacePaths    []string
	ExecutedCmds           []types.ExecutedCommandResult
	Attempts               []types.AttemptTelemetry
	Warnings               []string
	DurationMs             int64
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
