package types

import "time"

type AuditType string

const (
	AuditCodeDelivery    AuditType = "code_delivery"
	AuditDesignOrPlan    AuditType = "design_or_plan"
	AuditGeneralArtifact AuditType = "general_artifact"
)

type Verdict string

const (
	VerdictPass              Verdict = "PASS"
	VerdictFail              Verdict = "FAIL"
	VerdictNeedsHostEvidence Verdict = "NEEDS_HOST_EVIDENCE"
	VerdictEscalate          Verdict = "ESCALATE"
)

type FindingStatus string

const (
	StatusOpen      FindingStatus = "OPEN"
	StatusFixed     FindingStatus = "FIXED"
	StatusWithdrawn FindingStatus = "WITHDRAWN"
	StatusDisputed  FindingStatus = "DISPUTED"
	StatusRegressed FindingStatus = "REGRESSED"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

type ReverifyScope string

const (
	ScopeFailingOnly ReverifyScope = "failing_only"
	ScopeAll         ReverifyScope = "all"
)

type JobStatus string

const (
	JobRunning     JobStatus = "running"
	JobCompleted   JobStatus = "completed"
	JobFailed      JobStatus = "failed"
	JobCancelled   JobStatus = "cancelled"
	JobInterrupted JobStatus = "interrupted"
)

type ModelConfig struct {
	Alias           string `yaml:"alias" json:"alias"`
	Family          string `yaml:"family" json:"family"`
	Engine          string `yaml:"engine" json:"engine"`
	Model           string `yaml:"model" json:"model"`
	ReasoningEffort string `yaml:"reasoning_effort,omitempty" json:"reasoning_effort,omitempty"`
	APIFormat       string `yaml:"api_format,omitempty" json:"api_format,omitempty"`
}

type VerifyCommand struct {
	Cmd            []string `yaml:"cmd" json:"cmd"`
	TimeoutSeconds int      `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
}

type HostCommandOutput struct {
	Command  string `json:"command"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

type ToolCallRecord struct {
	Turn            int      `json:"turn"`
	Tool            string   `json:"tool"`
	Args            string   `json:"args"`
	PathsInspected  []string `json:"paths_inspected,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type DerivedInvariant struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	SourceRef   string `json:"source_ref"`
}

type Stage1Check struct {
	Requirement string `json:"requirement"`
	Status      string `json:"status"` // IMPLEMENTED | PARTIAL | MISSING | DIVERGED
	Evidence    string `json:"evidence"`
}

type ExecutedCommandResult struct {
	CommandID string   `json:"command_id"`
	Command   []string `json:"command"`
	Status    string   `json:"status"` // executed | unavailable | timeout
	ExitCode  int      `json:"exit_code"`
	Output    string   `json:"output"`
	Reason    string   `json:"reason,omitempty"`
}

type Finding struct {
	ID                    string        `json:"id"`
	Stage                 int           `json:"stage"`
	Severity              Severity      `json:"severity"`
	Status                FindingStatus `json:"status"`
	Location              string        `json:"location"`
	Summary               string        `json:"summary,omitempty"`
	Evidence              string        `json:"evidence"`
	CounterexampleOrImpact string       `json:"counterexample_or_impact"`
	WhyTestsMissedIt      string        `json:"why_tests_missed_it,omitempty"`
}

type Stage2Result struct {
	TestIntegrityStatus   string                  `json:"test_integrity_status,omitempty"` // SOLID | SUSPECT | CHEATING | N/A
	CommandsRun           []ExecutedCommandResult `json:"commands_run"`
	RequestedHostCommands []string                `json:"requested_host_commands"`
	Findings              []Finding               `json:"findings"`
}

type Stage3Result struct {
	Findings []Finding `json:"findings"`
}

type RoundResult struct {
	Verdict                  Verdict            `json:"verdict"`
	Summary                  string             `json:"summary,omitempty"`
	DerivedInvariants        []DerivedInvariant `json:"derived_invariants"`
	Stage1PlanChecks         []Stage1Check      `json:"stage1_plan_checks"`
	Stage2CodeAndTests       Stage2Result       `json:"stage2_code_and_tests"`
	Stage3SecurityInvariants Stage3Result       `json:"stage3_security_invariants"`
	Findings                 []Finding          `json:"findings"`
	GateNotes                []string           `json:"gate_notes,omitempty"`
}

type CorrelationGroup struct {
	ID         string   `json:"id"`
	Location   string   `json:"location"`
	Stage      int      `json:"stage"`
	Severity   Severity `json:"severity"`
	FindingIDs []string `json:"finding_ids"`
	Models     []string `json:"models"`
}

type SingleModelCatch struct {
	ModelAlias string  `json:"model_alias"`
	Finding    Finding `json:"finding"`
}

type Disagreement struct {
	Area        string             `json:"area"`
	ModelVerdicts map[string]Verdict `json:"model_verdicts"`
	Note        string             `json:"note"`
}

type SynthesizedReport struct {
	AggregateVerdict    Verdict                `json:"aggregate_verdict"`
	PerModelVerdicts    map[string]Verdict     `json:"per_model_verdicts"`
	PerModelResults     map[string]*RoundResult `json:"per_model_results"`
	FailedModels        map[string]string      `json:"failed_models,omitempty"`
	ConsensusIssues     []CorrelationGroup     `json:"consensus_issues"`
	SingleModelCatches  []SingleModelCatch     `json:"single_model_catches"`
	DirectDisagreements []Disagreement         `json:"direct_disagreements"`
	AllRequestedHostCmds []string              `json:"all_requested_host_commands,omitempty"`
}

type InlineArtifactRev struct {
	Round   int    `json:"round"`
	SHA256  string `json:"sha256"`
	Changed bool   `json:"changed"`
	Diff    string `json:"diff,omitempty"`
	Text    string `json:"text"`
}

type ReviewerState struct {
	Model                ModelConfig      `json:"model"`
	LatestVerdict        Verdict          `json:"latest_verdict,omitempty"`
	LatestResult         *RoundResult     `json:"latest_result,omitempty"`
	Transcript           []byte           `json:"transcript,omitempty"`
	Dialect              string           `json:"dialect,omitempty"`
	LastError            string           `json:"last_error,omitempty"`
	ToolCalls            []ToolCallRecord `json:"tool_calls,omitempty"`
	RequestedHostCmds    []string         `json:"requested_host_commands,omitempty"`
	TurnsUsed            int              `json:"turns_used"`
}

type ProgressSnapshot struct {
	AuditID     string    `json:"audit_id"`
	Status      JobStatus `json:"status"`
	Round       int       `json:"round"`
	ModelAlias  string    `json:"model_alias,omitempty"`
	Turn        int       `json:"turn,omitempty"`
	MaxTurns    int       `json:"max_turns,omitempty"`
	Activity    string    `json:"activity"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type StartAuditRequest struct {
	WorkspacePath      string              `json:"workspace_path"`
	Objective          string              `json:"objective"`
	AuditType          AuditType           `json:"audit_type,omitempty"`
	ArtifactPaths      []string            `json:"artifact_paths,omitempty"`
	ArtifactText       string              `json:"artifact_text,omitempty"`
	PlanPath           string              `json:"plan_path,omitempty"`
	PlanText           string              `json:"plan_text,omitempty"`
	DiffBase           string              `json:"diff_base,omitempty"`
	FocusPaths         []string            `json:"focus_paths,omitempty"`
	HostCommandOutputs []HostCommandOutput `json:"host_command_outputs,omitempty"`
	Models             []string            `json:"models,omitempty"`
	ReviewerCount      int                 `json:"reviewer_count,omitempty"`
	TargetFamilies     []string            `json:"target_families,omitempty"`
	CallerFamily       string              `json:"caller_family,omitempty"`
	AllowSameFamily    bool                `json:"allow_same_family,omitempty"`
	WaitSeconds        *int                `json:"wait_seconds,omitempty"`
}

type ReverifyRequest struct {
	AuditID            string              `json:"audit_id"`
	AuthorResponse     string              `json:"author_response"`
	ArtifactText       string              `json:"artifact_text,omitempty"`
	ArtifactPaths      []string            `json:"artifact_paths,omitempty"`
	HostCommandOutputs []HostCommandOutput `json:"host_command_outputs,omitempty"`
	ReverifyScope      ReverifyScope       `json:"reverify_scope,omitempty"`
	ColdStart          bool                `json:"cold_start,omitempty"`
	WaitSeconds        *int                `json:"wait_seconds,omitempty"`
}

type RoundHistoryEntry struct {
	RoundNumber      int                `json:"round_number"`
	SubstantiveRound int                `json:"substantive_round"`
	AuthorResponse   string             `json:"author_response,omitempty"`
	Verdict          Verdict            `json:"verdict"`
	Report           *SynthesizedReport `json:"report,omitempty"`
	SingleResult     *RoundResult       `json:"single_result,omitempty"`
	CompletedAt      time.Time          `json:"completed_at"`
}

type Session struct {
	AuditID           string                     `json:"audit_id"`
	Status            JobStatus                  `json:"status"`
	OwnerPID          int                        `json:"owner_pid"`
	HostFamily        string                     `json:"host_family"`
	AuditType         AuditType                  `json:"audit_type"`
	WorkspacePath     string                     `json:"workspace_path"`
	Request           StartAuditRequest          `json:"request"`
	ExplicitTargets   bool                       `json:"explicit_targets"`
	TotalRounds       int                        `json:"total_rounds"`
	SubstantiveRound  int                        `json:"substantive_round"`
	MaxRounds         int                        `json:"max_rounds"`
	LatestVerdict     Verdict                    `json:"latest_verdict,omitempty"`
	LatestReport      *SynthesizedReport         `json:"latest_report,omitempty"`
	LatestSingle      *RoundResult               `json:"latest_single,omitempty"`
	Reviewers         map[string]*ReviewerState  `json:"reviewers"`
	ReviewerOrder     []string                   `json:"reviewer_order"`
	InlineRevs        []InlineArtifactRev        `json:"inline_revs,omitempty"`
	History           []RoundHistoryEntry        `json:"history,omitempty"`
	Warnings          []string                   `json:"warnings,omitempty"`
	LastError         string                     `json:"last_error,omitempty"`
	Progress          ProgressSnapshot           `json:"progress"`
	CreatedAt         time.Time                  `json:"created_at"`
	UpdatedAt         time.Time                  `json:"updated_at"`
}

type AuditResponse struct {
	AuditID          string             `json:"audit_id"`
	Status           JobStatus          `json:"status"`
	AuditType        AuditType          `json:"audit_type"`
	HostFamily       string             `json:"host_family,omitempty"`
	Reviewers        []string           `json:"reviewers,omitempty"`
	Round            int                `json:"round"`
	SubstantiveRound int                `json:"substantive_round"`
	MaxRounds        int                `json:"max_rounds"`
	Verdict          Verdict            `json:"verdict,omitempty"`
	NextAction       string             `json:"next_action,omitempty"`
	Progress         *ProgressSnapshot  `json:"progress,omitempty"`
	Report           *RoundResult       `json:"report,omitempty"`
	MultiModelReport *SynthesizedReport `json:"multi_model_report,omitempty"`
	Warnings         []string           `json:"warnings,omitempty"`
	Error            string             `json:"error,omitempty"`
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
	HostFamily         string            `json:"host_family"`
	DefaultCount       int               `json:"default_reviewer_count"`
	DefaultReverify    ReverifyScope     `json:"default_reverify_scope"`
	MagpieReachable    bool              `json:"magpie_reachable"`
	MagpieError        string            `json:"magpie_error,omitempty"`
	Models             []ModelStatusInfo `json:"models"`
}
