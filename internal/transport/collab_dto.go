package transport

import (
	"strings"

	"crossverify/internal/types"
)

// DiscussProposalInput carries a technical proposal submitted via verify_discuss.
type DiscussProposalInput struct {
	Title          string                       `json:"title"`
	Summary        string                       `json:"summary"`
	Approach       string                       `json:"approach,omitempty"`
	Tradeoffs      string                       `json:"tradeoffs,omitempty"`
	Risks          string                       `json:"risks,omitempty"`
	EffortEstimate string                       `json:"effort_estimate,omitempty"`
	AffectedFiles  []string                     `json:"affected_files,omitempty"`
	Evaluation     *types.AlternativeEvaluation `json:"evaluation,omitempty"`
}

// DiscussRequest is the wire DTO for the additive MCP tool `verify_discuss`.
type DiscussRequest struct {
	Action          string                `json:"action"` // start | respond | rebut | history | summarize | park
	AuditID         string                `json:"audit_id"`
	ThreadID        string                `json:"thread_id,omitempty"`
	Topic           string                `json:"topic,omitempty"`
	FindingIDs      []string              `json:"finding_ids,omitempty"`
	Message         string                `json:"message,omitempty"`
	Stance          string                `json:"stance,omitempty"`
	Proposal        *DiscussProposalInput `json:"proposal,omitempty"`
	TargetReviewers []string              `json:"target_reviewers,omitempty"`
	VerifyCommands  []string              `json:"verify_commands,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	Detail          string                `json:"detail,omitempty"` // compact | full
	IdempotencyKey  string                `json:"idempotency_key,omitempty"`
}

// DiscussResponse is returned by `verify_discuss`.
type DiscussResponse struct {
	AuditID                  string                    `json:"audit_id"`
	CollaborationState       types.CollaborationState  `json:"collaboration_state"`
	Thread                   *types.DiscussionThread   `json:"thread,omitempty"`
	Threads                  []types.DiscussionThread  `json:"threads,omitempty"`
	Proposals                []types.TechnicalProposal `json:"proposals,omitempty"`
	Evidence                 []types.EvidenceReference `json:"evidence,omitempty"`
	Summary                  *types.ThreadSummary      `json:"summary,omitempty"`
	DecisionBrief            *types.DecisionBrief      `json:"decision_brief,omitempty"`
	PendingDecisionThreadIDs []string                  `json:"pending_decision_thread_ids,omitempty"`
	Replayed                 bool                      `json:"replayed,omitempty"`
	NextAction               string                    `json:"next_action,omitempty"`
	Warnings                 []string                  `json:"warnings,omitempty"`
}

// DecideRequest is the wire DTO for the additive MCP tool `verify_decide` (Phase 3).
type DecideRequest struct {
	Action                        string                       `json:"action"` // record | list | get
	AuditID                       string                       `json:"audit_id"`
	DecisionID                    string                       `json:"decision_id,omitempty"`
	ThreadID                      string                       `json:"thread_id,omitempty"`
	FindingIDs                    []string                     `json:"finding_ids,omitempty"`
	ProposalIDs                   []string                     `json:"proposal_ids,omitempty"`
	ProposalDispositions          map[string]string            `json:"proposal_dispositions,omitempty"`
	Outcome                       types.DecisionOutcome        `json:"outcome,omitempty"`
	Rationale                     string                       `json:"rationale,omitempty"`
	AcceptedRisks                 []string                     `json:"accepted_risks,omitempty"`
	AcceptedRecommendations       []string                     `json:"accepted_recommendations,omitempty"`
	AcceptedRecommendationReasons map[string]string            `json:"accepted_recommendation_reasons,omitempty"`
	RejectedAlternatives          []string                     `json:"rejected_alternatives,omitempty"`
	RejectedAlternativeReasons    map[string]string            `json:"rejected_alternative_reasons,omitempty"`
	Evaluation                    *types.AlternativeEvaluation `json:"evaluation,omitempty"`
	SupersedesDecisionID          string                       `json:"supersedes_decision_id,omitempty"`
	Author                        string                       `json:"author,omitempty"`
	Detail                        string                       `json:"detail,omitempty"` // compact | full
	IdempotencyKey                string                       `json:"idempotency_key,omitempty"`
}

// DecideResponse is returned by `verify_decide`.
type DecideResponse struct {
	AuditID            string                         `json:"audit_id"`
	CollaborationState types.CollaborationState       `json:"collaboration_state"`
	Decision           *types.DecisionRecord          `json:"decision,omitempty"`
	Decisions          []types.DecisionRecord         `json:"decisions,omitempty"`
	DecisionBrief      *types.DecisionBrief           `json:"decision_brief,omitempty"`
	Freshness          *types.DecisionFreshnessReport `json:"freshness,omitempty"`
	Replayed           bool                           `json:"replayed,omitempty"`
	NextAction         string                         `json:"next_action,omitempty"`
	Warnings           []string                       `json:"warnings,omitempty"`
}

// BaselineRequest is the wire DTO for the additive MCP tool `verify_baseline` (Phase 4, F-016).
// Supports standalone creation on a fresh workspace (workspace_path + requirements_text|requirements_path)
// BEFORE verify_start, as well as get/compare against an audit_id or baseline_id.
type BaselineRequest struct {
	Action           string   `json:"action"` // create | get | compare
	WorkspacePath    string   `json:"workspace_path,omitempty"`
	AuditID          string   `json:"audit_id,omitempty"`
	BaselineID       string   `json:"baseline_id,omitempty"`
	RequirementsText string   `json:"requirements_text,omitempty"`
	RequirementsPath string   `json:"requirements_path,omitempty"`
	Models           []string `json:"models,omitempty"`
	CallerFamily     string   `json:"caller_family,omitempty"`
	AllowSameFamily  bool     `json:"allow_same_family,omitempty"`
	CostBudgetUSD    float64  `json:"cost_budget_usd,omitempty"`
	Detail           string   `json:"detail,omitempty"` // compact | full
	IdempotencyKey   string   `json:"idempotency_key,omitempty"`
}

// BaselineResponse is returned by `verify_baseline`.
type BaselineResponse struct {
	BaselineID         string                    `json:"baseline_id,omitempty"`
	AuditID            string                    `json:"audit_id,omitempty"`
	CollaborationState types.CollaborationState  `json:"collaboration_state,omitempty"`
	Baseline           *types.AnalysisBaseline   `json:"baseline,omitempty"`
	Baselines          []types.AnalysisBaseline  `json:"baselines,omitempty"`
	GapFindings        []types.FindingEnrichment `json:"gap_findings,omitempty"`
	Replayed           bool                      `json:"replayed,omitempty"`
	NextAction         string                    `json:"next_action,omitempty"`
	Warnings           []string                  `json:"warnings,omitempty"`
}

// FindingsRequest is the wire DTO for the additive MCP tool `verify_findings` (Phase 5).
type FindingsRequest struct {
	Action           string                         `json:"action"` // list | get | validate | replay
	AuditID          string                         `json:"audit_id"`
	FindingID        string                         `json:"finding_id,omitempty"`
	FindingIDs       []string                       `json:"finding_ids,omitempty"`
	Severity         string                         `json:"severity,omitempty"`
	Category         string                         `json:"category,omitempty"`
	RequirementClass string                         `json:"requirement_class,omitempty"`
	ValidationState  string                         `json:"validation_state,omitempty"`
	VerifyCommands   []string                       `json:"verify_commands,omitempty"`
	FindingChecks    []types.FindingValidationCheck `json:"finding_checks,omitempty"`
	Detail           string                         `json:"detail,omitempty"` // compact | full
	IdempotencyKey   string                         `json:"idempotency_key,omitempty"`
}

// FindingsResponse is returned by `verify_findings`.
type FindingsResponse struct {
	AuditID            string                    `json:"audit_id"`
	CollaborationState types.CollaborationState  `json:"collaboration_state"`
	Finding            *types.FindingEnrichment  `json:"finding,omitempty"`
	Findings           []types.FindingEnrichment `json:"findings,omitempty"`
	Evidence           []types.EvidenceReference `json:"evidence,omitempty"`
	ReplayReport       *types.AuditReplayReport  `json:"replay_report,omitempty"`
	Replayed           bool                      `json:"replayed,omitempty"`
	NextAction         string                    `json:"next_action,omitempty"`
	Warnings           []string                  `json:"warnings,omitempty"`
}

// TasksRequest is the wire DTO for the additive MCP tool `verify_tasks` (Phase 6, F-010).
type TasksRequest struct {
	Action                     string                      `json:"action"` // create | list | get | update | verify | plan | execute | pause | resume | cancel | rollback
	AuditID                    string                      `json:"audit_id"`
	TaskID                     string                      `json:"task_id,omitempty"`
	ExpectedRevision           uint64                      `json:"expected_revision,omitempty"`
	Title                      string                      `json:"title,omitempty"`
	Description                string                      `json:"description,omitempty"`
	DecisionID                 string                      `json:"decision_id,omitempty"`
	FindingIDs                 []string                    `json:"finding_ids,omitempty"`
	DependsOnTaskIDs           []string                    `json:"depends_on_task_ids,omitempty"`
	AffectedFiles              []string                    `json:"affected_files,omitempty"`
	AcceptedSolutionKeys       []string                    `json:"accepted_solution_keys,omitempty"`
	SourceOpportunityID        string                      `json:"source_opportunity_id,omitempty"`
	ObjectiveGrantID           string                      `json:"objective_grant_id,omitempty"`
	RecommendationBucket       types.RecommendationBucket  `json:"recommendation_bucket,omitempty"`
	OptionalProductOpportunity bool                        `json:"optional_product_opportunity,omitempty"`
	VerificationMode           types.TaskVerificationMode  `json:"verification_mode,omitempty"`
	VerifyCommandIDs           []string                    `json:"verify_command_ids,omitempty"`
	Status                     types.ImprovementTaskStatus `json:"status,omitempty"`
	Reason                     string                      `json:"reason,omitempty"`
	ReReviewAuditID            string                      `json:"re_review_audit_id,omitempty"`
	ReReviewRound              int                         `json:"re_review_round,omitempty"`
	Detail                     string                      `json:"detail,omitempty"` // compact | full
	IdempotencyKey             string                      `json:"idempotency_key,omitempty"`
	Edits                      []types.FileEditOp          `json:"edits,omitempty"`
	AttemptID                  string                      `json:"attempt_id,omitempty"`
	Reconcile                  bool                        `json:"reconcile,omitempty"`
	MaxDiagnosisIterations     int                         `json:"max_diagnosis_iterations,omitempty"`
	AutonomyMode               string                      `json:"autonomy_mode,omitempty"`
}

// Normalize trims whitespace on scalar fields and normalizes RecommendationBucket in-place.
// Unrecognized non-empty RecommendationBucket values are trimmed and preserved so callers can
// fail closed during validation rather than silently dropping invalid input.
func (r *TasksRequest) Normalize() {
	if r == nil {
		return
	}
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.AuditID = strings.TrimSpace(r.AuditID)
	r.TaskID = strings.TrimSpace(r.TaskID)
	r.Title = strings.TrimSpace(r.Title)
	r.Description = strings.TrimSpace(r.Description)
	r.DecisionID = strings.TrimSpace(r.DecisionID)
	r.SourceOpportunityID = strings.TrimSpace(r.SourceOpportunityID)
	r.ObjectiveGrantID = strings.TrimSpace(r.ObjectiveGrantID)
	if rawBucket := strings.TrimSpace(string(r.RecommendationBucket)); rawBucket != "" {
		if norm := types.NormalizeRecommendationBucket(rawBucket); norm != "" {
			r.RecommendationBucket = norm
		} else {
			r.RecommendationBucket = types.RecommendationBucket(rawBucket)
		}
	} else {
		r.RecommendationBucket = ""
	}
	r.Reason = strings.TrimSpace(r.Reason)
	r.ReReviewAuditID = strings.TrimSpace(r.ReReviewAuditID)
	r.Detail = strings.ToLower(strings.TrimSpace(r.Detail))
	r.IdempotencyKey = strings.TrimSpace(r.IdempotencyKey)
	r.AttemptID = strings.TrimSpace(r.AttemptID)
	r.AutonomyMode = strings.ToLower(strings.TrimSpace(r.AutonomyMode))
}

// TasksResponse is returned by `verify_tasks`.
type TasksResponse struct {
	AuditID              string                          `json:"audit_id"`
	CollaborationState   types.CollaborationState        `json:"collaboration_state"`
	Task                 *types.ImprovementTask          `json:"task,omitempty"`
	Tasks                []types.ImprovementTask         `json:"tasks,omitempty"`
	Replayed             bool                            `json:"replayed,omitempty"`
	NextAction           string                          `json:"next_action,omitempty"`
	PermissionSummary    string                          `json:"permission_summary,omitempty"`
	Warnings             []string                        `json:"warnings,omitempty"`
	ExecutionPlan        *types.TaskExecutionPlan        `json:"execution_plan,omitempty"`
	ActiveExecution      *types.TaskExecutionAttempt     `json:"active_execution,omitempty"`
	ConfirmationRequired bool                            `json:"confirmation_required,omitempty"`
	RecoveryEntries      []types.PromotionRecoveryEntry  `json:"recovery_entries,omitempty"`
	WorkflowCoordination *types.TaskWorkflowCoordination `json:"workflow_coordination,omitempty"`
	CommandResults       []types.ExecutedCommandResult   `json:"command_results,omitempty"`
	DiagnosisSummary     string                          `json:"diagnosis_summary,omitempty"`
}
