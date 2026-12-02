package types

import (
	"encoding/json"
	"errors"
	"time"
)

type AuditType string

const (
	AuditCodeDelivery    AuditType = "code_delivery"
	AuditDesignOrPlan    AuditType = "design_or_plan"
	AuditGeneralArtifact AuditType = "general_artifact"
	AuditOptionSelection AuditType = "option_selection"
)

type DeliveryMode string

const (
	DeliveryPreCommit DeliveryMode = "pre_commit"
	DeliveryCommitted DeliveryMode = "committed"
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
	Command  string   `json:"command"`
	Argv     []string `json:"argv,omitempty"`
	ExitCode int      `json:"exit_code"`
	Output   string   `json:"output"`
}

// UnmarshalJSON enforces that JSON callers explicitly provide "exit_code"
// instead of silently decoding an omitted field as 0 (passing).
func (h *HostCommandOutput) UnmarshalJSON(data []byte) error {
	type alias struct {
		Command  string   `json:"command"`
		Argv     []string `json:"argv,omitempty"`
		ExitCode *int     `json:"exit_code"`
		Output   string   `json:"output"`
	}
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	if a.ExitCode == nil {
		return errors.New("host_command_outputs entry missing required integer field \"exit_code\"")
	}
	h.Command = a.Command
	h.Argv = a.Argv
	h.ExitCode = *a.ExitCode
	h.Output = a.Output
	return nil
}

type FileEvidence struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line,omitempty"`
	EndLine         int    `json:"end_line,omitempty"`
	IsDeletion      bool   `json:"is_deletion,omitempty"`
	Source          string `json:"source"`                       // "read_file" | "git_diff"
	ContentSHA256   string `json:"content_sha256,omitempty"`     // tool-time SHA-256 of delivered file bytes
	ContentLFSHA256 string `json:"content_lf_sha256,omitempty"`  // tool-time LF-normalized SHA-256 (for Windows autocrlf committed-blob check)
}

type CandidateOption struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

type OptionAssessment struct {
	OptionID         string   `json:"option_id"`
	Title            string   `json:"title,omitempty"`
	Feasibility      string   `json:"feasibility"` // VIABLE | RISKY | INFEASIBLE
	Pros             []string `json:"pros"`
	Cons             []string `json:"cons"`
	Dealbreakers     []string `json:"dealbreakers,omitempty"`
	CodebaseEvidence []string `json:"codebase_evidence"`
}

type OptionEvaluation struct {
	RecommendedOption    string             `json:"recommended_option,omitempty"`
	Rationale            string             `json:"rationale"`
	Options              []OptionAssessment `json:"options"`
	SuggestedAlternative string             `json:"suggested_alternative,omitempty"`
}

type TokenUsage struct {
	PromptTokens     int  `json:"prompt_tokens"`
	CompletionTokens int  `json:"completion_tokens"`
	ReasoningTokens  int  `json:"reasoning_tokens,omitempty"`
	CacheReadTokens  int  `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int  `json:"cache_write_tokens,omitempty"`
	TotalTokens      int  `json:"total_tokens"`
	Calls            int  `json:"calls"`
	ReportedCalls    int  `json:"reported_calls"`
	UsageComplete    bool `json:"usage_complete"`
}

func (u *TokenUsage) Add(other TokenUsage) {
	u.PromptTokens += other.PromptTokens
	u.CompletionTokens += other.CompletionTokens
	u.ReasoningTokens += other.ReasoningTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
	u.TotalTokens += other.TotalTokens
	u.Calls += other.Calls
	u.ReportedCalls += other.ReportedCalls
	u.UsageComplete = u.Calls > 0 && u.ReportedCalls == u.Calls
}

type AttemptTelemetry struct {
	ModelAlias string     `json:"model_alias"`
	Model      string     `json:"model"`
	Succeeded  bool       `json:"succeeded"`
	Error      string     `json:"error,omitempty"`
	DurationMs int64      `json:"duration_ms"`
	Usage      TokenUsage `json:"usage"`
}

type RoundTelemetry struct {
	DurationMs int64                 `json:"duration_ms"`
	TotalUsage TokenUsage            `json:"total_usage"`
	ByModel    map[string]TokenUsage `json:"by_model,omitempty"`
	Attempts   []AttemptTelemetry    `json:"attempts,omitempty"`
}

type ActiveAttempt struct {
	AttemptID string    `json:"attempt_id"`
	StartedAt time.Time `json:"started_at"`
}

type AttemptRecord struct {
	AttemptID   string         `json:"attempt_id"`
	RoundNumber int            `json:"round_number,omitempty"` // 0 for failed/cancelled/interrupted
	Status      string         `json:"status"`                 // completed | failed | cancelled | interrupted
	Error       string         `json:"error,omitempty"`
	StartedAt   time.Time      `json:"started_at"`
	CompletedAt time.Time      `json:"completed_at"`
	Telemetry   RoundTelemetry `json:"telemetry"`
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
	ID                     string        `json:"id"`
	Stage                  int           `json:"stage"`
	Severity               Severity      `json:"severity"`
	Status                 FindingStatus `json:"status"`
	OptionID               string        `json:"option_id,omitempty"`
	Location               string        `json:"location"`
	Summary                string        `json:"summary,omitempty"`
	Evidence               string        `json:"evidence"`
	CounterexampleOrImpact string        `json:"counterexample_or_impact"`
	WhyTestsMissedIt       string        `json:"why_tests_missed_it,omitempty"`
	MinimalFix             string        `json:"minimal_fix,omitempty"`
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
	OptionEvaluation         *OptionEvaluation  `json:"option_evaluation,omitempty"`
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
	AggregateVerdict     Verdict                 `json:"aggregate_verdict"`
	PerModelVerdicts     map[string]Verdict      `json:"per_model_verdicts"`
	PerModelResults      map[string]*RoundResult `json:"per_model_results"`
	UsedModels           map[string]string       `json:"used_models,omitempty"`
	FailedModels         map[string]string       `json:"failed_models,omitempty"`
	ConsensusIssues      []CorrelationGroup      `json:"consensus_issues"`
	SingleModelCatches   []SingleModelCatch      `json:"single_model_catches"`
	DirectDisagreements  []Disagreement          `json:"direct_disagreements"`
	AllRequestedHostCmds []string                `json:"all_requested_host_commands,omitempty"`
}

type InlineArtifactRev struct {
	Round   int    `json:"round"`
	SHA256  string `json:"sha256"`
	Changed bool   `json:"changed"`
	Diff    string `json:"diff,omitempty"`
	Text    string `json:"text"`
}

type ReviewerState struct {
	Model                  ModelConfig             `json:"model"`
	LatestVerdict          Verdict                 `json:"latest_verdict,omitempty"`
	LatestResult           *RoundResult            `json:"latest_result,omitempty"`
	Transcript             []byte                  `json:"transcript,omitempty"`
	LastFailedTranscript   json.RawMessage         `json:"last_failed_transcript,omitempty"`
	Dialect                string                  `json:"dialect,omitempty"`
	LastError              string                  `json:"last_error,omitempty"`
	ToolCalls              []ToolCallRecord        `json:"tool_calls,omitempty"`
	RequestedHostCmds       []string                `json:"requested_host_commands,omitempty"`
	FailedVerifyCmds        []ExecutedCommandResult `json:"failed_verify_commands,omitempty"`
	FailedVerifyCmdsTracked bool                    `json:"failed_verify_commands_tracked,omitempty"`
	ArchivedFindings        []Finding               `json:"archived_findings,omitempty"`
	EvaluatedCandidateHash  string                  `json:"evaluated_candidate_hash,omitempty"`
	EvaluatedCodeRevHash    string                  `json:"evaluated_code_rev_hash,omitempty"`
	EvaluatedArtifactHashes map[string]string        `json:"evaluated_artifact_hashes,omitempty"`
	EvaluatedCitedHashes    map[string]string        `json:"evaluated_cited_hashes,omitempty"`
	VerifiedStage1Citations []VerifiedStage1Citation `json:"verified_stage1_citations,omitempty"`
	EvaluatedWorktreeHashes map[string]string        `json:"evaluated_worktree_hashes,omitempty"`
	PendingInspectPaths     []string                `json:"pending_inspect_paths,omitempty"`
	LastTelemetry           *RoundTelemetry         `json:"last_telemetry,omitempty"`
	TurnsUsed              int                     `json:"turns_used"`
}

type VerifiedStage1Citation struct {
	Path          string `json:"path"`
	StartLine     int    `json:"start_line,omitempty"`
	EndLine       int    `json:"end_line,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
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

type RoundHistoryEntry struct {
	RoundNumber      int                `json:"round_number"`
	SubstantiveRound int                `json:"substantive_round"`
	TriageOnly       bool               `json:"triage_only,omitempty"`
	AuthorResponse   string             `json:"author_response,omitempty"`
	Verdict          Verdict            `json:"verdict"`
	Report           *SynthesizedReport `json:"report,omitempty"`
	SingleResult     *RoundResult       `json:"single_result,omitempty"`
	Telemetry        *RoundTelemetry    `json:"telemetry,omitempty"`
	CompletedAt      time.Time          `json:"completed_at"`
}

// TrustedGitContext holds server-collected, read-only workspace Git state injected as
// authoritative harness context (never derived from author prose) and used by the gate.
type TrustedGitContext struct {
	Available           bool              `json:"available"`
	InventoryComplete   bool              `json:"inventory_complete"` // false if diff_base lookup failed, index flags hide changes, or committed range != HEAD
	DocsOnlyEligible    bool              `json:"docs_only_eligible"` // true only when every changed path is a regular non-executable doc file (mode 100644)
	Branch              string            `json:"branch,omitempty"`
	HeadSHA             string            `json:"head_sha,omitempty"`
	HeadFullSHA         string            `json:"head_full_sha,omitempty"`
	HeadTreeSHA         string            `json:"head_tree_sha,omitempty"`
	ChangedFiles        []string          `json:"changed_files,omitempty"`         // full workspace-relative paths for gate checks
	DisplayChangedFiles []string          `json:"display_changed_files,omitempty"` // sensitive-masked paths for prompt display
	DeletedFiles        []string          `json:"deleted_files,omitempty"`         // tracked deleted paths (staged, unstaged, or rename sources)
	DirtyFiles          []string          `json:"dirty_files,omitempty"`           // uncommitted working-tree or staged dirty paths
	DisplayDirtyFiles   []string          `json:"display_dirty_files,omitempty"`   // sensitive-masked dirty paths for prompts/gate notes
	NonDocModePaths     []string          `json:"non_doc_mode_paths,omitempty"`    // tracked paths with non-100644 Git mode (100755/120000/160000)
	FileHashes                 map[string]string `json:"file_hashes,omitempty"`                   // "<gitMode>:<blobOID>" of reviewed working-tree bytes for changed files
	StagedFileHashes           map[string]string `json:"staged_file_hashes,omitempty"`            // "<idxMode>:<idxOID>" for staged non-LFS clean-filtered files differing from working-tree OID (F-004)
	FilteredStagedFiles        []string          `json:"filtered_staged_files,omitempty"`         // sorted workspace-relative staged non-LFS clean-filtered paths requiring staged-diff inspection
	DisplayFilteredStagedFiles []string          `json:"display_filtered_staged_files,omitempty"` // sensitive-masked list for Trusted Harness Context
	FileContentSHAs            map[string]string `json:"file_content_shas,omitempty"`             // pre-round raw SHA-256 of changed working-tree files (for pre_commit PASS binding)
	IgnoredFileSHAs     map[string]string `json:"ignored_file_shas,omitempty"`     // pre-round raw SHA-256 of existing non-sensitive ignored regular files (for pre_commit evidence binding)
	IgnoredSkippedDirs  []string          `json:"ignored_skipped_dirs,omitempty"`  // skipped heavy ignored dirs (e.g. node_modules) where pre-round presence could not be enumerated
	IgnoredCapExceeded  bool              `json:"ignored_cap_exceeded,omitempty"`  // true if ignored-file snapshot hit file/byte cap
	IgnoredStatusFailed bool              `json:"ignored_status_failed,omitempty"` // true if pre-round git status --ignored failed
}

type HumanApproval struct {
	ApprovedAt      time.Time `json:"approved_at"`
	Reason          string    `json:"reason"`
	AcknowledgedIDs []string  `json:"acknowledged_finding_ids,omitempty"`
	ApprovedByTTY   bool      `json:"approved_by_tty"`
	OriginalVerdict Verdict   `json:"original_verdict,omitempty"`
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

type Session struct {
	AuditID                     string                    `json:"audit_id"`
	Status                      JobStatus                 `json:"status"`
	OwnerPID                    int                       `json:"owner_pid"`
	HostFamily                  string                    `json:"host_family"`
	AuditType                   AuditType                 `json:"audit_type"`
	DeliveryMode                DeliveryMode              `json:"delivery_mode,omitempty"`
	WorkspacePath               string                    `json:"workspace_path"`
	Request                     StartAuditRequest         `json:"request"`
	ExplicitTargets             bool                      `json:"explicit_targets"`
	TotalRounds                 int                       `json:"total_rounds"`
	SubstantiveRound            int                       `json:"substantive_round"`
	LastRoundTriageOnly         bool                      `json:"last_round_triage_only,omitempty"`
	MaxRounds                   int                       `json:"max_rounds"`
	LatestVerdict               Verdict                   `json:"latest_verdict,omitempty"`
	LatestReport                *SynthesizedReport        `json:"latest_report,omitempty"`
	LatestSingle                *RoundResult              `json:"latest_single,omitempty"`
	LatestTelemetry             *RoundTelemetry           `json:"latest_telemetry,omitempty"`
	CumulativeUsage             TokenUsage                `json:"cumulative_usage,omitempty"`
	ActiveAttempt               *ActiveAttempt            `json:"active_attempt,omitempty"`
	AttemptLog                  []AttemptRecord           `json:"attempt_log,omitempty"`
	VerifiedDeletedFiles        []string                  `json:"verified_deleted_files,omitempty"`
	VerifiedDeletedFilesTracked bool                      `json:"verified_deleted_files_tracked,omitempty"`
	VerifiedHeadSHA             string                    `json:"verified_head_sha,omitempty"`
	VerifiedTreeSHA             string                    `json:"verified_tree_sha,omitempty"`
	VerifiedFileHashes          map[string]string         `json:"verified_file_hashes,omitempty"`
	VerifiedStagedFileHashes    map[string]string         `json:"verified_staged_file_hashes,omitempty"`
	VerifiedFileHashesTracked   bool                      `json:"verified_file_hashes_tracked,omitempty"`
	VerifiedGitUnavailable      bool                      `json:"verified_git_unavailable,omitempty"`
	HumanApproval               *HumanApproval            `json:"human_approval,omitempty"`
	Reviewers                   map[string]*ReviewerState `json:"reviewers"`
	ReviewerOrder               []string                  `json:"reviewer_order"`
	InlineRevs                  []InlineArtifactRev       `json:"inline_revs,omitempty"`
	History                     []RoundHistoryEntry       `json:"history,omitempty"`
	Warnings                    []string                  `json:"warnings,omitempty"`
	LastError                   string                    `json:"last_error,omitempty"`
	Progress                    ProgressSnapshot          `json:"progress"`
	CreatedAt                   time.Time                 `json:"created_at"`
	UpdatedAt                   time.Time                 `json:"updated_at"`
}

type AuditResponse struct {
	AuditID          string             `json:"audit_id"`
	Status           JobStatus          `json:"status"`
	AuditType        AuditType          `json:"audit_type"`
	DeliveryMode     DeliveryMode       `json:"delivery_mode,omitempty"`
	HostFamily       string             `json:"host_family,omitempty"`
	Reviewers        []string           `json:"reviewers,omitempty"`
	Round            int                `json:"round"`
	SubstantiveRound int                `json:"substantive_round"`
	TriageOnly       bool               `json:"triage_only,omitempty"`
	MaxRounds        int                `json:"max_rounds"`
	Verdict          Verdict            `json:"verdict,omitempty"`
	NextAction       string             `json:"next_action,omitempty"`
	Progress         *ProgressSnapshot  `json:"progress,omitempty"`
	Report           *RoundResult         `json:"report,omitempty"`
	MultiModelReport *SynthesizedReport   `json:"multi_model_report,omitempty"`
	CompactSummary   *CompactAuditSummary `json:"compact_summary,omitempty"`
	SessionPath      string               `json:"session_path,omitempty"`
	HumanApproval    *HumanApproval       `json:"human_approval,omitempty"`
	LatestTelemetry  *RoundTelemetry      `json:"latest_telemetry,omitempty"`
	CumulativeUsage  *TokenUsage        `json:"cumulative_usage,omitempty"`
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
