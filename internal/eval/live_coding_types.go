package eval

import (
	"context"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/types"
)

const (
	// Execution modes distinguishing local controlled HTTP integration runs
	// from operator-authorized runs against live external model providers.
	LiveCodingExecutionModeControlledHTTP = "controlled_http_integration"
	LiveCodingExecutionModeLiveProvider   = "live_provider_authorized"

	// Terminal report statuses for live coding evaluation.
	LiveCodingStatusDenied    = "denied"
	LiveCodingStatusCancelled = "cancelled"
	LiveCodingStatusFailed    = "failed"
	LiveCodingStatusCompleted = "completed"

	// Explicit suite budget enforcement contracts (INV-SUITE-BUDGET).
	SuiteBudgetContractSharedLedger          = "shared_suite_ledger_enforced"
	SuiteBudgetContractExternalHostUnmetered = "crossverify_only_external_host_unmetered"

	// Stage status values.
	LiveCodingStagePassed                = "passed"
	LiveCodingStageFailed                = "failed"
	LiveCodingStageSkippedCleanFirstPass = "skipped_clean_first_pass"
	LiveCodingStageSkipped               = "skipped"
	LiveCodingStageCancelled             = "cancelled"
)

// Exact 10-stage canonical live coding evaluation pipeline names.
const (
	LiveCodingStageProjectUnderstanding    = "project_understanding"
	LiveCodingStageRequirementDiscovery    = "requirement_discovery"
	LiveCodingStageImplementationPlanning  = "implementation_planning"
	LiveCodingStageCodeGeneration          = "code_generation"
	LiveCodingStageWorkspaceModification   = "workspace_modification"
	LiveCodingStageTestExecution           = "test_execution"
	LiveCodingStageFailureDiagnosis        = "failure_diagnosis"
	LiveCodingStageIterativeRepair         = "iterative_repair"
	LiveCodingStageIndependentVerification = "independent_verification"
	LiveCodingStageKnowledgeUpdate         = "knowledge_update"
)

// HostFileEdit represents a workspace-relative file mutation proposed by a HostCodingAgent.
type HostFileEdit struct {
	Path    string `json:"path"`
	Action  string `json:"action,omitempty"` // create | modify | delete
	Content string `json:"content,omitempty"`
}

// HostPlanRequest carries project context and discovered requirements to the HostCodingAgent.
type HostPlanRequest struct {
	ScenarioID           string            `json:"scenario_id"`
	Objective            string            `json:"objective"`
	Requirements         string            `json:"requirements"`
	WorkspaceDir         string            `json:"workspace_dir"`
	Files                map[string]string `json:"files,omitempty"`
	UnderstandingSummary string            `json:"understanding_summary,omitempty"`
	BaselineRequirements []string          `json:"baseline_requirements,omitempty"`
}

// HostPlanOutput captures the HostCodingAgent's implementation plan and usage accounting.
type HostPlanOutput struct {
	PlanSummary      string           `json:"plan_summary"`
	TargetFiles      []string         `json:"target_files,omitempty"`
	Steps            []string         `json:"steps,omitempty"`
	Usage            types.TokenUsage `json:"usage,omitempty"`
	EstimatedCostUSD float64          `json:"estimated_cost_usd,omitempty"`
}

// HostCodeRequest asks the HostCodingAgent to generate code edits implementing the plan.
type HostCodeRequest struct {
	ScenarioID   string            `json:"scenario_id"`
	Objective    string            `json:"objective"`
	Requirements string            `json:"requirements"`
	PlanSummary  string            `json:"plan_summary"`
	TargetFiles  []string          `json:"target_files,omitempty"`
	WorkspaceDir string            `json:"workspace_dir"`
	Files        map[string]string `json:"files,omitempty"`
}

// HostCodeOutput captures generated file edits (or direct workspace edits in external command mode).
type HostCodeOutput struct {
	Summary          string           `json:"summary"`
	Edits            []HostFileEdit   `json:"edits,omitempty"`
	DirectApplied    bool             `json:"direct_applied,omitempty"`
	Usage            types.TokenUsage `json:"usage,omitempty"`
	EstimatedCostUSD float64          `json:"estimated_cost_usd,omitempty"`
}

// HostRepairRequest feeds CrossVerify-observed confined test failures back to the HostCodingAgent.
type HostRepairRequest struct {
	ScenarioID         string            `json:"scenario_id"`
	Objective          string            `json:"objective"`
	Requirements       string            `json:"requirements"`
	Iteration          int               `json:"iteration"`
	ObservedTestCmd    string            `json:"observed_test_cmd"`
	ObservedExitCode   int               `json:"observed_exit_code"`
	ObservedTestOutput string            `json:"observed_test_output"`
	WorkspaceDir       string            `json:"workspace_dir"`
	Files              map[string]string `json:"files,omitempty"`
}

// HostRepairOutput captures the HostCodingAgent's failure diagnosis and repair edits.
type HostRepairOutput struct {
	Diagnosis        string           `json:"diagnosis"`
	RootCause        string           `json:"root_cause,omitempty"`
	Edits            []HostFileEdit   `json:"edits,omitempty"`
	DirectApplied    bool             `json:"direct_applied,omitempty"`
	Usage            types.TokenUsage `json:"usage,omitempty"`
	EstimatedCostUSD float64          `json:"estimated_cost_usd,omitempty"`
}

// HostCodingAgent is the pluggable host coding agent boundary used by RunLiveCodingEval.
// CrossVerify never claims autonomous code authoring; all code generation and repair are
// delegated to a concrete HostCodingAgent implementation while CrossVerify owns orchestration,
// confined execution observation, cross-family Gate v2.0 verification, and KG updates.
type HostCodingAgent interface {
	Name() string
	Family() string
	MeteredBySuiteLedger() bool
	Plan(ctx context.Context, req HostPlanRequest) (HostPlanOutput, error)
	GenerateCode(ctx context.Context, req HostCodeRequest) (HostCodeOutput, error)
	DiagnoseAndRepair(ctx context.Context, req HostRepairRequest) (HostRepairOutput, error)
}

// LiveCodingScenarioSpec defines a self-contained disposable workspace scenario for live E2E validation.
type LiveCodingScenarioSpec struct {
	ScenarioID              string            `json:"scenario_id"`
	Title                   string            `json:"title"`
	Objective               string            `json:"objective"`
	RequirementsText        string            `json:"requirements_text"`
	Files                   map[string]string `json:"files"`
	ProtectedFiles          []string          `json:"protected_files,omitempty"`
	RequiredAcceptanceTests []string          `json:"required_acceptance_tests,omitempty"`
	TestCommand             []string          `json:"test_command,omitempty"`
	FocusPaths              []string          `json:"focus_paths,omitempty"`
}

// LiveCodingEvalOptions configures RunLiveCodingEval with strict fail-closed admission,
// budget accounting, cross-family enforcement, and subprocess confinement controls.
type LiveCodingEvalOptions struct {
	AuthorizeLiveCoding bool
	EnableLiveRunner    bool
	BudgetUSD           float64

	HostModelAlias     string
	ReviewerModelAlias string

	// Config is the resolved operator configuration. Repo .crossverify.yaml execution commands
	// are NEVER trusted or loaded by the live coding evaluator.
	Config *config.Config

	// Optional hooks for controlled local HTTP integration testing or custom metered HostCodingAgent injection.
	ProviderFactory  func(cfg *config.Config, model types.ModelConfig) (engine.ProviderAdapter, error)
	HostAgentFactory func(suiteLedger *engine.CostLedger) (HostCodingAgent, error)
	HostAgent        HostCodingAgent

	// Explicit separate external-command mode (outside budgeted-suite host metering contract).
	ExternalHostCommandMode   bool
	AllowUnmeteredHostCommand bool
	ExternalHostCommand       []string
	ExternalHostFamily        string
	ExternalHostTimeout       time.Duration

	// Process confinement controls (INV-PROCESS-CONFINEMENT); inherits operator Autonomy defaults if unset.
	AllowUnconfinedSubprocesses bool
	SandboxWrapper              []string

	// ExecutionMode labels controlled HTTP integration vs authorized live provider runs.
	ExecutionMode       string
	MaxRepairIterations int
	TestTimeoutSeconds  int
	Scenarios           []LiveCodingScenarioSpec
}

// LiveCodingStageResult captures observed execution outcome and evidence for one of the 10 stages.
type LiveCodingStageResult struct {
	Index      int            `json:"index"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Summary    string         `json:"summary,omitempty"`
	Error      string         `json:"error,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
	DurationMs int64          `json:"duration_ms"`
}

// LiveCodingScenarioResult captures full end-to-end evidence for a single live coding scenario.
type LiveCodingScenarioResult struct {
	ScenarioID                   string                  `json:"scenario_id"`
	Title                        string                  `json:"title"`
	Status                       string                  `json:"status"`
	Passed                       bool                    `json:"passed"`
	Error                        string                  `json:"error,omitempty"`
	HostModelAlias               string                  `json:"host_model_alias,omitempty"`
	HostFamily                   string                  `json:"host_family"`
	ReviewerModelAlias           string                  `json:"reviewer_model_alias"`
	ReviewerFamily               string                  `json:"reviewer_family"`
	BaselineID                   string                  `json:"baseline_id,omitempty"`
	AuditID                      string                  `json:"audit_id,omitempty"`
	AuditVerdict                 string                  `json:"audit_verdict,omitempty"`
	DecisionID                   string                  `json:"decision_id,omitempty"`
	DecisionDigest               string                  `json:"decision_digest,omitempty"`
	PreEditSnapshotDigest        string                  `json:"pre_edit_snapshot_digest,omitempty"`
	PostEditSnapshotDigest       string                  `json:"post_edit_snapshot_digest,omitempty"`
	FinalSnapshotDigest          string                  `json:"final_snapshot_digest,omitempty"`
	ReviewVerifiedSnapshotDigest string                  `json:"review_verified_snapshot_digest,omitempty"`
	ObservedChangedFiles         []string                `json:"observed_changed_files,omitempty"`
	FirstPassPassed              bool                    `json:"first_pass_passed"`
	RepairIterations             int                     `json:"repair_iterations"`
	RepairedSuccessfully         bool                    `json:"repaired_successfully"`
	InitialKGDigest              string                  `json:"initial_kg_digest,omitempty"`
	UpdatedKGDigest              string                  `json:"updated_kg_digest,omitempty"`
	Stages                       []LiveCodingStageResult `json:"stages"`
	Warnings                     []string                `json:"warnings,omitempty"`
	LatencyMs                    int64                   `json:"latency_ms"`
}

// HostAgentMetrics isolates all code-authoring and repair telemetry attributed strictly to
// the HostCodingAgent (never conflated with CrossVerify's own orchestration capabilities).
type HostAgentMetrics struct {
	AgentName             string  `json:"agent_name,omitempty"`
	AgentFamily           string  `json:"agent_family,omitempty"`
	MeteredBySuiteLedger  bool    `json:"metered_by_suite_ledger"`
	PlanCalls             int     `json:"plan_calls"`
	GenerationCalls       int     `json:"generation_calls"`
	DiagnosisCalls        int     `json:"diagnosis_calls"`
	FirstPassSuccessRate  float64 `json:"first_pass_success_rate"`
	RepairIterationsTotal int     `json:"repair_iterations_total"`
	RepairSuccessRate     float64 `json:"repair_success_rate"`
	PromptTokens          int     `json:"prompt_tokens"`
	CompletionTokens      int     `json:"completion_tokens"`
	EstimatedCostUSD      float64 `json:"estimated_cost_usd"`
}

// OrchestrationMetrics isolates CrossVerify's own engineering orchestration, confined observation,
// cross-family Gate v2.0 verification, budget enforcement, and knowledge update telemetry.
type OrchestrationMetrics struct {
	ScenariosTotal            int     `json:"scenarios_total"`
	ScenariosPassed           int     `json:"scenarios_passed"`
	UnderstandingSucceeded    int     `json:"understanding_succeeded"`
	RequirementsDiscovered    int     `json:"requirements_discovered"`
	WorkspaceSnapshotVerified int     `json:"workspace_snapshot_verified"`
	ObservedTestRuns          int     `json:"observed_test_runs"`
	ObservedFailuresCaught    int     `json:"observed_failures_caught"`
	IndependentReviewExecuted int     `json:"independent_review_executed"`
	IndependentReviewPassed   int     `json:"independent_review_passed"`
	CrossFamilyEnforced       bool    `json:"cross_family_enforced"`
	ReviewerCommandsConfined  bool    `json:"reviewer_commands_confined"`
	KnowledgeGraphUpdated     int     `json:"knowledge_graph_updated"`
	SuiteBudgetUSD            float64 `json:"suite_budget_usd"`
	SuiteBudgetSpentUSD       float64 `json:"suite_budget_spent_usd"`
	SuiteBudgetReservedUSD    float64 `json:"suite_budget_reserved_usd"`
	SuiteBudgetUncertainUSD   float64 `json:"suite_budget_uncertain_usd"`
	SuiteBudgetEnforced       bool    `json:"suite_budget_enforced"`
	SuiteBoundViolated        bool    `json:"suite_bound_violated"`
}

// LiveCodingEvalReport is the authoritative, honest end-to-end report produced by RunLiveCodingEval.
type LiveCodingEvalReport struct {
	Status                   string                     `json:"status"` // denied | cancelled | failed | completed
	Executed                 bool                       `json:"executed"`
	Passed                   bool                       `json:"passed"`
	DenialReason             string                     `json:"denial_reason,omitempty"`
	Error                    string                     `json:"error,omitempty"`
	ExecutionMode            string                     `json:"execution_mode"`
	SuiteBudgetContract      string                     `json:"suite_budget_contract"`
	BudgetFullyEnforced      bool                       `json:"budget_fully_enforced"`
	DependsOnHostCodingAgent bool                       `json:"depends_on_host_coding_agent"`
	DisclosureNote           string                     `json:"disclosure_note"`
	GeneratedAt              time.Time                  `json:"generated_at"`
	TotalLatencyMs           int64                      `json:"total_latency_ms"`
	Scenarios                []LiveCodingScenarioResult `json:"scenarios,omitempty"`
	HostAgentMetrics         HostAgentMetrics           `json:"host_agent_metrics"`
	OrchestrationMetrics     OrchestrationMetrics       `json:"orchestration_metrics"`
	Warnings                 []string                   `json:"warnings,omitempty"`
}
