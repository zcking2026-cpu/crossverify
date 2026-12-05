package persistence

import (
	"encoding/json"
	"time"

	"crossverify/internal/types"
)

const (
	LegacyBindingMaxSchemaVersion = 1
	NativeBindingMinSchemaVersion = 2
	CurrentSessionSchemaVersion   = 2
)

// PersistedAuditSpec stores the audit request parameters on disk inside Session.Request.
// WaitSeconds explicitly keeps `json:"wait_seconds,omitempty"` so existing v1/v2 session files
// round-trip byte-losslessly.
type PersistedAuditSpec struct {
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
}

type ActiveAttempt struct {
	AttemptID string    `json:"attempt_id"`
	StartedAt time.Time `json:"started_at"`
}

type AttemptRecord struct {
	AttemptID   string               `json:"attempt_id"`
	RoundNumber int                  `json:"round_number,omitempty"` // 0 for failed/cancelled/interrupted
	Status      string               `json:"status"`                 // completed | failed | cancelled | interrupted
	Error       string               `json:"error,omitempty"`
	StartedAt   time.Time            `json:"started_at"`
	CompletedAt time.Time            `json:"completed_at"`
	Telemetry   types.RoundTelemetry `json:"telemetry"`
}

type ReviewerState struct {
	Model                     types.ModelConfig              `json:"model"`
	LatestVerdict             types.Verdict                  `json:"latest_verdict,omitempty"`
	LatestResult              *types.RoundResult             `json:"latest_result,omitempty"`
	Transcript                []byte                         `json:"transcript,omitempty"`
	LastFailedTranscript      json.RawMessage                `json:"last_failed_transcript,omitempty"`
	Dialect                   string                         `json:"dialect,omitempty"`
	LastError                 string                         `json:"last_error,omitempty"`
	ToolCalls                 []types.ToolCallRecord         `json:"tool_calls,omitempty"`
	RequestedHostCmds         []string                       `json:"requested_host_commands,omitempty"`
	FailedVerifyCmds          []types.ExecutedCommandResult  `json:"failed_verify_commands,omitempty"`
	FailedVerifyCmdsTracked   bool                           `json:"failed_verify_commands_tracked,omitempty"`
	ArchivedFindings          []types.Finding                `json:"archived_findings,omitempty"`
	EvaluatedCandidateHash    string                         `json:"evaluated_candidate_hash,omitempty"`
	EvaluatedCodeRevHash      string                         `json:"evaluated_code_rev_hash,omitempty"`
	EvaluatedArtifactHashes   map[string]string              `json:"evaluated_artifact_hashes,omitempty"`
	EvaluatedCitedHashes      map[string]string              `json:"evaluated_cited_hashes,omitempty"`
	VerifiedStage1Citations   []types.VerifiedStage1Citation `json:"verified_stage1_citations,omitempty"`
	EvaluatedWorktreeHashes   map[string]string              `json:"evaluated_worktree_hashes,omitempty"`
	EvaluatedPolicyVersion    string                         `json:"evaluated_policy_version,omitempty"`
	EvaluatedEvidenceDigest   string                         `json:"evaluated_evidence_digest,omitempty"`
	EvaluatedDenyPolicyDigest string                         `json:"evaluated_deny_policy_digest,omitempty"`
	PendingInspectPaths       []string                       `json:"pending_inspect_paths,omitempty"`
	LastTelemetry             *types.RoundTelemetry          `json:"last_telemetry,omitempty"`
	TurnsUsed                 int                            `json:"turns_used"`
}

type RoundHistoryEntry struct {
	RoundNumber      int                      `json:"round_number"`
	SubstantiveRound int                      `json:"substantive_round"`
	TriageOnly       bool                     `json:"triage_only,omitempty"`
	AuthorResponse   string                   `json:"author_response,omitempty"`
	Verdict          types.Verdict            `json:"verdict"`
	Report           *types.SynthesizedReport `json:"report,omitempty"`
	SingleResult     *types.RoundResult       `json:"single_result,omitempty"`
	Telemetry        *types.RoundTelemetry    `json:"telemetry,omitempty"`
	CompletedAt      time.Time                `json:"completed_at"`
}

type HumanApproval struct {
	ApprovedAt      time.Time          `json:"approved_at"`
	Reason          string             `json:"reason"`
	AcknowledgedIDs []string           `json:"acknowledged_finding_ids,omitempty"`
	ApprovedByTTY   bool               `json:"approved_by_tty"`
	OriginalVerdict types.Verdict      `json:"original_verdict,omitempty"`
	Binding         *types.PassBinding `json:"binding,omitempty"`
}

type Session struct {
	SchemaVersion                int                          `json:"schema_version,omitempty"`
	AuditID                      string                       `json:"audit_id"`
	Status                       types.JobStatus              `json:"status"`
	OwnerPID                     int                          `json:"owner_pid"`
	HostFamily                   string                       `json:"host_family"`
	AuditType                    types.AuditType              `json:"audit_type"`
	DeliveryMode                 types.DeliveryMode           `json:"delivery_mode,omitempty"`
	WorkspacePath                string                       `json:"workspace_path"`
	Request                      PersistedAuditSpec           `json:"request"`
	ExplicitTargets              bool                         `json:"explicit_targets"`
	TotalRounds                  int                          `json:"total_rounds"`
	SubstantiveRound             int                          `json:"substantive_round"`
	LastRoundTriageOnly          bool                         `json:"last_round_triage_only,omitempty"`
	MaxRounds                    int                          `json:"max_rounds"`
	LatestVerdict                types.Verdict                `json:"latest_verdict,omitempty"`
	LatestReport                 *types.SynthesizedReport     `json:"latest_report,omitempty"`
	LatestSingle                 *types.RoundResult           `json:"latest_single,omitempty"`
	LatestTelemetry              *types.RoundTelemetry        `json:"latest_telemetry,omitempty"`
	CumulativeUsage              types.TokenUsage             `json:"cumulative_usage,omitempty"`
	ActiveAttempt                *ActiveAttempt               `json:"active_attempt,omitempty"`
	AttemptLog                   []AttemptRecord              `json:"attempt_log,omitempty"`
	VerifiedDeletedFiles         []string                     `json:"verified_deleted_files,omitempty"`
	VerifiedDeletedFilesTracked  bool                         `json:"verified_deleted_files_tracked,omitempty"`
	VerifiedHeadSHA              string                       `json:"verified_head_sha,omitempty"`
	VerifiedTreeSHA              string                       `json:"verified_tree_sha,omitempty"`
	VerifiedFileHashes           map[string]string            `json:"verified_file_hashes,omitempty"`
	VerifiedStagedFileHashes     map[string]string            `json:"verified_staged_file_hashes,omitempty"`
	VerifiedFileHashesTracked    bool                         `json:"verified_file_hashes_tracked,omitempty"`
	VerifiedGitUnavailable       bool                         `json:"verified_git_unavailable,omitempty"`
	PassBinding                  *types.PassBinding           `json:"pass_binding,omitempty"`
	MigratedFromLegacy           bool                         `json:"-"`
	HumanApproval                *HumanApproval               `json:"human_approval,omitempty"`
	Reviewers                    map[string]*ReviewerState    `json:"reviewers"`
	ReviewerOrder                []string                     `json:"reviewer_order"`
	InlineRevs                   []types.InlineArtifactRev    `json:"inline_revs,omitempty"`
	History                      []RoundHistoryEntry          `json:"history,omitempty"`
	Warnings                     []string                     `json:"warnings,omitempty"`
	LastError                    string                       `json:"last_error,omitempty"`
	Progress                     types.ProgressSnapshot       `json:"progress"`
	ReverifyReceipts             map[string]types.OpReceipt   `json:"reverify_receipts,omitempty"`
	CancelReceipts               map[string]types.OpReceipt   `json:"cancel_receipts,omitempty"`
	WorkflowPlan                 *types.EffectiveWorkflowPlan `json:"workflow_plan,omitempty"`
	WorkflowPlanVersion          int                          `json:"workflow_plan_version,omitempty"`
	GraphContextDenyPolicyDigest string                       `json:"graph_context_deny_policy_digest,omitempty"`
	FindingDenyDigests           map[string]string            `json:"finding_deny_digests,omitempty"`
	DenyPolicyChanged            bool                         `json:"deny_policy_changed,omitempty"`
	CreatedAt                    time.Time                    `json:"created_at"`
	UpdatedAt                    time.Time                    `json:"updated_at"`
}
