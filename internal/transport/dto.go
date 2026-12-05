package transport

import (
	"time"

	"crossverify/internal/types"
)

type StartAuditRequest struct {
	WorkspacePath         string                    `json:"workspace_path"`
	Objective             string                    `json:"objective"`
	AuditType             types.AuditType           `json:"audit_type,omitempty"`
	DeliveryMode          types.DeliveryMode        `json:"delivery_mode,omitempty"`
	ArtifactPaths         []string                  `json:"artifact_paths,omitempty"`
	ArtifactText          string                    `json:"artifact_text,omitempty"`
	PlanPath              string                    `json:"plan_path,omitempty"`
	PlanText              string                    `json:"plan_text,omitempty"`
	DiffBase              string                    `json:"diff_base,omitempty"`
	FocusPaths            []string                  `json:"focus_paths,omitempty"`
	Options               []types.CandidateOption   `json:"options,omitempty"`
	HostCommandOutputs    []types.HostCommandOutput `json:"host_command_outputs,omitempty"`
	Models                []string                  `json:"models,omitempty"`
	ReviewerCount         int                       `json:"reviewer_count,omitempty"`
	TargetFamilies        []string                  `json:"target_families,omitempty"`
	CallerFamily          string                    `json:"caller_family,omitempty"`
	AllowSameFamily       bool                      `json:"allow_same_family,omitempty"`
	ReasoningEffort       string                    `json:"reasoning_effort,omitempty"`
	MaxTurns              int                       `json:"max_turns,omitempty"`
	WaitSeconds           *int                      `json:"wait_seconds,omitempty"`
	Detail                string                    `json:"detail,omitempty"`
	Roles                 []string                  `json:"roles,omitempty"`
	BaselineID            string                    `json:"baseline_id,omitempty"`
	CostBudgetUSD         float64                   `json:"cost_budget_usd,omitempty"`
	TaskType              types.TaskType            `json:"task_type,omitempty"`
	WorkflowDepth         types.WorkflowDepth       `json:"workflow_depth,omitempty"`
	IncludeDiscovery      *bool                     `json:"include_discovery,omitempty"`
	IncludeImpactAnalysis *bool                     `json:"include_impact_analysis,omitempty"`
	AutonomyMode          string                    `json:"autonomy_mode,omitempty"`
	UseKnowledgeGraph     *bool                     `json:"use_knowledge_graph,omitempty"`
	IdempotencyKey        string                    `json:"idempotency_key,omitempty"`
}

type ReverifyRequest struct {
	AuditID            string                    `json:"audit_id"`
	AuthorResponse     string                    `json:"author_response"`
	ArtifactText       string                    `json:"artifact_text,omitempty"`
	ArtifactPaths      []string                  `json:"artifact_paths,omitempty"`
	Options            []types.CandidateOption   `json:"options,omitempty"`
	HostCommandOutputs []types.HostCommandOutput `json:"host_command_outputs,omitempty"`
	ReverifyScope      types.ReverifyScope       `json:"reverify_scope,omitempty"`
	ColdStart          bool                      `json:"cold_start,omitempty"`
	TriageOnly         bool                      `json:"triage_only,omitempty"`
	ReasoningEffort    string                    `json:"reasoning_effort,omitempty"`
	MaxTurns           int                       `json:"max_turns,omitempty"`
	WaitSeconds        *int                      `json:"wait_seconds,omitempty"`
	Detail             string                    `json:"detail,omitempty"`
	CostBudgetUSD      float64                   `json:"cost_budget_usd,omitempty"`
	IdempotencyKey     string                    `json:"idempotency_key,omitempty"`
}

type StatusRequest struct {
	AuditID     string `json:"audit_id"`
	WaitSeconds *int   `json:"wait_seconds,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

type CancelRequest struct {
	AuditID        string `json:"audit_id"`
	AttemptID      string `json:"attempt_id,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

type ModelsRequest struct {
	CallerFamily     string `json:"caller_family,omitempty"`
	IncludeProviders bool   `json:"include_providers,omitempty"`
	IncludeProfiles  bool   `json:"include_profiles,omitempty"`
}

type CompactAuditSummary struct {
	Summary                   string                             `json:"summary,omitempty"`
	SeverityCounts            map[string]int                     `json:"severity_counts,omitempty"`
	BlockingSummaries         []string                           `json:"blocking_summaries,omitempty"`
	SuggestedFixGroups        map[string][]string                `json:"suggested_fix_groups,omitempty"`
	RequestedHostCommands     []string                           `json:"requested_host_commands,omitempty"`
	OptionEvaluation          *types.OptionEvaluation            `json:"option_evaluation,omitempty"`
	PerModelOptionEvaluations map[string]*types.OptionEvaluation `json:"per_model_option_evaluations,omitempty"`
	GateNotes                 []string                           `json:"gate_notes,omitempty"`
	DetailHint                string                             `json:"detail_hint,omitempty"`
}

// ApprovalSummary mirrors persistence.HumanApproval on the wire with identical JSON keys.
type ApprovalSummary struct {
	ApprovedAt      time.Time          `json:"approved_at"`
	Reason          string             `json:"reason"`
	AcknowledgedIDs []string           `json:"acknowledged_finding_ids,omitempty"`
	ApprovedByTTY   bool               `json:"approved_by_tty"`
	OriginalVerdict types.Verdict      `json:"original_verdict,omitempty"`
	Binding         *types.PassBinding `json:"binding,omitempty"`
}

type AuditResponse struct {
	AuditID            string                       `json:"audit_id"`
	Status             types.JobStatus              `json:"status"`
	AuditType          types.AuditType              `json:"audit_type"`
	DeliveryMode       types.DeliveryMode           `json:"delivery_mode,omitempty"`
	HostFamily         string                       `json:"host_family,omitempty"`
	Reviewers          []string                     `json:"reviewers,omitempty"`
	Roles              []string                     `json:"roles,omitempty"`
	Round              int                          `json:"round"`
	SubstantiveRound   int                          `json:"substantive_round"`
	TriageOnly         bool                         `json:"triage_only,omitempty"`
	MaxRounds          int                          `json:"max_rounds"`
	Verdict            types.Verdict                `json:"verdict,omitempty"`
	NextAction         string                       `json:"next_action,omitempty"`
	Progress           *types.ProgressSnapshot      `json:"progress,omitempty"`
	Report             *types.RoundResult           `json:"report,omitempty"`
	MultiModelReport   *types.SynthesizedReport     `json:"multi_model_report,omitempty"`
	CompactSummary     *CompactAuditSummary         `json:"compact_summary,omitempty"`
	SessionPath        string                       `json:"session_path,omitempty"`
	HumanApproval      *ApprovalSummary             `json:"human_approval,omitempty"`
	LatestTelemetry    *types.RoundTelemetry        `json:"latest_telemetry,omitempty"`
	CumulativeUsage    *types.TokenUsage            `json:"cumulative_usage,omitempty"`
	EstimatedCostUSD   *float64                     `json:"estimated_cost_usd,omitempty"`
	CostLedger         *types.CostLedgerSnapshot    `json:"cost_ledger,omitempty"`
	CollaborationState types.CollaborationState     `json:"collaboration_state,omitempty"`
	BaselineID         string                       `json:"baseline_id,omitempty"`
	OpenThreads        int                          `json:"open_threads,omitempty"`
	PendingDecisions   int                          `json:"pending_decisions,omitempty"`
	OpenTasks          int                          `json:"open_tasks,omitempty"`
	WorkflowPlan       *types.EffectiveWorkflowPlan `json:"workflow_plan,omitempty"`
	Warnings           []string                     `json:"warnings,omitempty"`
	Error              string                       `json:"error,omitempty"`
}

type ModelStatusInfo struct {
	Alias              string `json:"alias"`
	Family             string `json:"family"`
	Engine             string `json:"engine"`
	Provider           string `json:"provider,omitempty"`
	Model              string `json:"model"`
	APIFormat          string `json:"api_format"`
	Eligible           bool   `json:"eligible"`
	ExcludedSameFamily bool   `json:"excluded_same_family"`
	PresentInMagpie    bool   `json:"present_in_magpie"`
}

type ModelsResponse struct {
	HostFamily      string                             `json:"host_family"`
	DefaultCount    int                                `json:"default_reviewer_count"`
	DefaultReverify types.ReverifyScope                `json:"default_reverify_scope"`
	MagpieReachable bool                               `json:"magpie_reachable"`
	MagpieError     string                             `json:"magpie_error,omitempty"`
	Models          []ModelStatusInfo                  `json:"models"`
	Providers       []types.ProviderStatusInfo         `json:"providers,omitempty"`
	Profiles        []types.ReviewerPerformanceProfile `json:"profiles,omitempty"`
}
