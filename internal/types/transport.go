package types

type StartAuditRequest struct {
	WorkspacePath      string              `json:"workspace_path"`
	Objective          string              `json:"objective"`
	AuditType          AuditType           `json:"audit_type,omitempty"`
	DeliveryMode       DeliveryMode        `json:"delivery_mode,omitempty"`
	ArtifactPaths      []string            `json:"artifact_paths,omitempty"`
	ArtifactText       string              `json:"artifact_text,omitempty"`
	PlanPath           string              `json:"plan_path,omitempty"`
	PlanText           string              `json:"plan_text,omitempty"`
	DiffBase           string              `json:"diff_base,omitempty"`
	FocusPaths         []string            `json:"focus_paths,omitempty"`
	Options            []CandidateOption   `json:"options,omitempty"`
	HostCommandOutputs []HostCommandOutput `json:"host_command_outputs,omitempty"`
	Models             []string            `json:"models,omitempty"`
	ReviewerCount      int                 `json:"reviewer_count,omitempty"`
	TargetFamilies     []string            `json:"target_families,omitempty"`
	CallerFamily       string              `json:"caller_family,omitempty"`
	AllowSameFamily    bool                `json:"allow_same_family,omitempty"`
	ReasoningEffort    string              `json:"reasoning_effort,omitempty"`
	MaxTurns           int                 `json:"max_turns,omitempty"`
	WaitSeconds        *int                `json:"wait_seconds,omitempty"`
}

type ReverifyRequest struct {
	AuditID            string              `json:"audit_id"`
	AuthorResponse     string              `json:"author_response"`
	ArtifactText       string              `json:"artifact_text,omitempty"`
	ArtifactPaths      []string            `json:"artifact_paths,omitempty"`
	Options            []CandidateOption   `json:"options,omitempty"`
	HostCommandOutputs []HostCommandOutput `json:"host_command_outputs,omitempty"`
	ReverifyScope      ReverifyScope       `json:"reverify_scope,omitempty"`
	ColdStart          bool                `json:"cold_start,omitempty"`
	TriageOnly         bool                `json:"triage_only,omitempty"`
	ReasoningEffort    string              `json:"reasoning_effort,omitempty"`
	MaxTurns           int                 `json:"max_turns,omitempty"`
	WaitSeconds        *int                `json:"wait_seconds,omitempty"`
}

type CompactAuditSummary struct {
	Summary                   string                       `json:"summary,omitempty"`
	SeverityCounts            map[string]int               `json:"severity_counts,omitempty"`
	BlockingSummaries         []string                     `json:"blocking_summaries,omitempty"`
	SuggestedFixGroups        map[string][]string          `json:"suggested_fix_groups,omitempty"`
	RequestedHostCommands     []string                     `json:"requested_host_commands,omitempty"`
	OptionEvaluation          *OptionEvaluation            `json:"option_evaluation,omitempty"`
	PerModelOptionEvaluations map[string]*OptionEvaluation `json:"per_model_option_evaluations,omitempty"`
	GateNotes                 []string                     `json:"gate_notes,omitempty"`
	DetailHint                string                       `json:"detail_hint,omitempty"`
}

type AuditResponse struct {
	AuditID          string               `json:"audit_id"`
	Status           JobStatus            `json:"status"`
	AuditType        AuditType            `json:"audit_type"`
	DeliveryMode     DeliveryMode         `json:"delivery_mode,omitempty"`
	HostFamily       string               `json:"host_family,omitempty"`
	Reviewers        []string             `json:"reviewers,omitempty"`
	Round            int                  `json:"round"`
	SubstantiveRound int                  `json:"substantive_round"`
	TriageOnly       bool                 `json:"triage_only,omitempty"`
	MaxRounds        int                  `json:"max_rounds"`
	Verdict          Verdict              `json:"verdict,omitempty"`
	NextAction       string               `json:"next_action,omitempty"`
	Progress         *ProgressSnapshot    `json:"progress,omitempty"`
	Report           *RoundResult         `json:"report,omitempty"`
	MultiModelReport *SynthesizedReport   `json:"multi_model_report,omitempty"`
	CompactSummary   *CompactAuditSummary `json:"compact_summary,omitempty"`
	SessionPath      string               `json:"session_path,omitempty"`
	HumanApproval    *HumanApproval       `json:"human_approval,omitempty"`
	LatestTelemetry  *RoundTelemetry      `json:"latest_telemetry,omitempty"`
	CumulativeUsage  *TokenUsage          `json:"cumulative_usage,omitempty"`
	Warnings         []string             `json:"warnings,omitempty"`
	Error            string               `json:"error,omitempty"`
}

type ModelStatusInfo struct {
	Alias              string `json:"alias"`
	Family             string `json:"family"`
	Engine             string `json:"engine"`
	Model              string `json:"model"`
	APIFormat          string `json:"api_format"`
	Eligible           bool   `json:"eligible"`
	ExcludedSameFamily bool   `json:"excluded_same_family"`
	PresentInMagpie    bool   `json:"present_in_magpie"`
}

type ModelsResponse struct {
	HostFamily      string            `json:"host_family"`
	DefaultCount    int               `json:"default_reviewer_count"`
	DefaultReverify ReverifyScope     `json:"default_reverify_scope"`
	MagpieReachable bool              `json:"magpie_reachable"`
	MagpieError     string            `json:"magpie_error,omitempty"`
	Models          []ModelStatusInfo `json:"models"`
}
