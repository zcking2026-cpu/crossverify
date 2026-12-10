package types

import "time"

// DecisionOutcome captures the primary model's explicit technical decision.
// DecisionRecords are strictly advisory and NEVER authorize Git delivery or mint PassBinding (INV-1).
type DecisionOutcome string

const (
	DecisionAccept            DecisionOutcome = "ACCEPT"
	DecisionPartialAccept     DecisionOutcome = "PARTIAL_ACCEPT"
	DecisionReject            DecisionOutcome = "REJECT"
	DecisionDefer             DecisionOutcome = "DEFER"
	DecisionNeedsMoreEvidence DecisionOutcome = "NEEDS_MORE_EVIDENCE"
)

func (o DecisionOutcome) IsValid() bool {
	switch o {
	case DecisionAccept, DecisionPartialAccept, DecisionReject, DecisionDefer, DecisionNeedsMoreEvidence:
		return true
	default:
		return false
	}
}

// DecisionContractSignature records a digest-bound structural baseline for one non-sensitive
// workspace file captured from live bytes at decision-recording time (INV-10, F-005).
type DecisionContractSignature struct {
	Path                    string `json:"path"`
	FileSHA256              string `json:"file_sha256"`
	ExportedSignatureDigest string `json:"exported_signature_digest,omitempty"`
}

// AlternativeDimensionScores captures the structured engineering comparison
// for a proposed alternative (1..5 scale where 0 = unset, 5 = most favorable).
type AlternativeDimensionScores struct {
	FunctionalCompleteness  int `json:"functional_completeness,omitempty"`
	UserExperience          int `json:"user_experience,omitempty"`
	Complexity              int `json:"complexity,omitempty"`
	Maintainability         int `json:"maintainability,omitempty"`
	Performance             int `json:"performance,omitempty"`
	Reliability             int `json:"reliability,omitempty"`
	Compatibility           int `json:"compatibility,omitempty"`
	Extensibility           int `json:"extensibility,omitempty"`
	ImplementationCost      int `json:"implementation_cost,omitempty"`
	LongTermOperationalCost int `json:"long_term_operational_cost,omitempty"`
	Correctness             int `json:"correctness,omitempty"`
	Simplicity              int `json:"simplicity,omitempty"`
	OperationalCost         int `json:"operational_cost,omitempty"`
	ImplementationEffort    int `json:"implementation_effort,omitempty"`
	LongTermComplexity      int `json:"long_term_complexity,omitempty"`
	UserImpact              int `json:"user_impact,omitempty"`
	MigrationRequirements   int `json:"migration_requirements,omitempty"`
	Reversibility           int `json:"reversibility,omitempty"`
	EvidenceQuality         int `json:"evidence_quality,omitempty"`
}

// AlternativeEvaluation structures the evidence, trade-offs, hidden dependencies, long-term
// consequences, and uncertainties of an engineering alternative (Phase 7 Sec 5 / Phase 9).
type AlternativeEvaluation struct {
	Dimensions                     AlternativeDimensionScores `json:"dimensions,omitempty"`
	SupportingEvidence             []string                   `json:"supporting_evidence,omitempty"`
	Advantages                     []string                   `json:"advantages,omitempty"`
	Disadvantages                  []string                   `json:"disadvantages,omitempty"`
	HiddenDependencies             []string                   `json:"hidden_dependencies,omitempty"`
	LongTermConsequences           []string                   `json:"long_term_consequences,omitempty"`
	Confidence                     float64                    `json:"confidence,omitempty"`
	UnresolvedUncertainties        []string                   `json:"unresolved_uncertainties,omitempty"`
	ExistingAlternativesConsidered []string                   `json:"existing_alternatives_considered,omitempty"`
	MigrationPlan                  string                     `json:"migration_plan,omitempty"`
	ReversibilityNotes             string                     `json:"reversibility_notes,omitempty"`
	EvidenceUncertaintySummary     string                     `json:"evidence_uncertainty_summary,omitempty"`
}

// AlternativeComparisonRow summarizes one evaluated alternative in a DecisionBrief matrix.
type AlternativeComparisonRow struct {
	ProposalID string                 `json:"proposal_id,omitempty"`
	Title      string                 `json:"title"`
	Status     string                 `json:"status,omitempty"`
	Author     string                 `json:"author,omitempty"`
	Evaluation *AlternativeEvaluation `json:"evaluation,omitempty"`
}

// DimensionComparisonRow summarizes per-proposal scores and the leading option for one dimension.
type DimensionComparisonRow struct {
	Dimension         string         `json:"dimension"`
	ScoresByProposal  map[string]int `json:"scores_by_proposal,omitempty"`
	LeadingProposalID string         `json:"leading_proposal_id,omitempty"` // proposal ID, "tie", or ""
	TradeoffNote      string         `json:"tradeoff_note,omitempty"`
}

// DecisionBrief assembles the engineering decision summary while explicitly keeping
// final decision authority with the host agent or human developer.
type DecisionBrief struct {
	DecisionAuthority             string                     `json:"decision_authority"` // host_or_human_only
	DecisionID                    string                     `json:"decision_id,omitempty"`
	Outcome                       DecisionOutcome            `json:"outcome,omitempty"`
	AlternativesEvaluated         []AlternativeComparisonRow `json:"alternatives_evaluated,omitempty"`
	TradeoffComparison            []DimensionComparisonRow   `json:"tradeoff_comparison,omitempty"`
	JudgmentComparison            []DimensionComparisonRow   `json:"judgment_comparison,omitempty"`
	SupportingEvidence            []string                   `json:"supporting_evidence,omitempty"`
	Advantages                    []string                   `json:"advantages,omitempty"`
	Disadvantages                 []string                   `json:"disadvantages,omitempty"`
	HiddenDependencies            []string                   `json:"hidden_dependencies,omitempty"`
	LongTermConsequences          []string                   `json:"long_term_consequences,omitempty"`
	AcceptedRecommendations       []string                   `json:"accepted_recommendations,omitempty"`
	AcceptedRecommendationReasons map[string]string          `json:"accepted_recommendation_reasons,omitempty"`
	RejectedAlternatives          []string                   `json:"rejected_alternatives,omitempty"`
	RejectedAlternativeReasons    map[string]string          `json:"rejected_alternative_reasons,omitempty"`
	Confidence                    float64                    `json:"confidence,omitempty"`
	UnresolvedUncertainties       []string                   `json:"unresolved_uncertainties,omitempty"`
	ProposalDispositionsUsed      map[string]string          `json:"proposal_dispositions_used,omitempty"`
}

// DecisionFreshnessStatus describes comparable live-code freshness for one DecisionRecord.
type DecisionFreshnessStatus struct {
	DecisionID              string   `json:"decision_id"`
	Outcome                 string   `json:"outcome,omitempty"`
	Stale                   bool     `json:"stale"`
	StaleReason             string   `json:"stale_reason,omitempty"`
	SupersededBy            string   `json:"superseded_by,omitempty"`
	SnapshotFormat          string   `json:"snapshot_format,omitempty"`
	SnapshotComparison      string   `json:"snapshot_comparison"` // fresh | drifted | commit_provenance_only | unknown
	ContractComparison      string   `json:"contract_comparison"` // unchanged | changed | unknown
	ContractChanged         bool     `json:"contract_changed,omitempty"`
	ChangedPaths            []string `json:"changed_paths,omitempty"`
	RequirementComparison   string   `json:"requirement_comparison,omitempty"` // unchanged | changed | unknown
	RequirementsChanged     bool     `json:"requirements_changed,omitempty"`
	ChangedRequirementPaths []string `json:"changed_requirement_paths,omitempty"`
	CodeInventoryComparison string   `json:"code_inventory_comparison,omitempty"` // unchanged | changed | unknown
	FreshnessVerified       bool     `json:"freshness_verified"`
}

// DecisionFreshnessReport reports live-code-authoritative freshness across audit decisions.
type DecisionFreshnessReport struct {
	LiveCodeAuthoritative bool                      `json:"live_code_authoritative"`
	LiveSnapshotFormat    string                    `json:"live_snapshot_format,omitempty"`
	LiveSnapshotSHA       string                    `json:"live_snapshot_sha,omitempty"`
	Entries               []DecisionFreshnessStatus `json:"entries,omitempty"`
}

// DecisionRecord is an append-only, digest-bound engineering decision record (Phase 3 / Phase 7).
type DecisionRecord struct {
	ID                            string                      `json:"id"`
	AuditID                       string                      `json:"audit_id"`
	ThreadID                      string                      `json:"thread_id,omitempty"`
	FindingIDs                    []string                    `json:"finding_ids,omitempty"`
	ProposalIDs                   []string                    `json:"proposal_ids,omitempty"`
	ProposalDispositions          map[string]string           `json:"proposal_dispositions,omitempty"`
	Outcome                       DecisionOutcome             `json:"outcome"`
	Rationale                     string                      `json:"rationale"`
	AcceptedRisks                 []string                    `json:"accepted_risks,omitempty"`
	AcceptedRecommendations       []string                    `json:"accepted_recommendations,omitempty"`
	AcceptedRecommendationReasons map[string]string           `json:"accepted_recommendation_reasons,omitempty"`
	RejectedAlternatives          []string                    `json:"rejected_alternatives,omitempty"`
	RejectedAlternativeReasons    map[string]string           `json:"rejected_alternative_reasons,omitempty"`
	SnapshotSHA                   string                      `json:"snapshot_sha,omitempty"`
	SnapshotFormat                string                      `json:"snapshot_format,omitempty"` // workspace_fingerprint_v2 | git_head_sha
	ContractBaseline              []DecisionContractSignature `json:"contract_baseline,omitempty"`
	RequirementBaseline           []DecisionContractSignature `json:"requirement_baseline,omitempty"`
	RequirementBaselineCaptured   bool                        `json:"requirement_baseline_captured,omitempty"`
	CodeInventorySHA256           string                      `json:"code_inventory_sha256,omitempty"`
	Evaluation                    *AlternativeEvaluation      `json:"evaluation,omitempty"`
	SupersedesDecisionID          string                      `json:"supersedes_decision_id,omitempty"`
	Author                        string                      `json:"author,omitempty"`
	RecordDigest                  string                      `json:"record_digest"`
	CreatedAt                     time.Time                   `json:"created_at"`
}

// BaselineRequirementItem captures one independently extracted requirement before seeing primary rationale (Phase 4).
type BaselineRequirementItem struct {
	ID                  string                  `json:"id"`
	Title               string                  `json:"title"`
	Description         string                  `json:"description"`
	Class               RequirementClass        `json:"class"` // EXPLICIT | IMPLIED | OPTIONAL | NEEDS_CLARIFICATION
	DerivationRationale string                  `json:"derivation_rationale,omitempty"`
	AcceptanceCriteria  []string                `json:"acceptance_criteria,omitempty"`
	VerificationCheck   *FindingValidationCheck `json:"verification_check,omitempty"`
}

// AnalysisBaseline is an immutable pre-rationale functional analysis artifact (Phase 4, F-016).
// Can be created standalone on a fresh workspace before verify_start and adopted atomically via baseline_id.
type AnalysisBaseline struct {
	ID                      string                    `json:"id"`
	NormalizedWorkspacePath string                    `json:"normalized_workspace_path"`
	AuditID                 string                    `json:"audit_id,omitempty"`
	RequirementsSHA256      string                    `json:"requirements_sha256"`
	RequirementsSource      string                    `json:"requirements_source,omitempty"`
	WorkspaceSnapshotSHA    string                    `json:"workspace_snapshot_sha,omitempty"`
	BaselineDigest          string                    `json:"baseline_digest"`
	Summary                 string                    `json:"summary,omitempty"`
	Items                   []BaselineRequirementItem `json:"items"`
	BusinessRules           []string                  `json:"business_rules,omitempty"`
	UserJourneys            []string                  `json:"user_journeys,omitempty"`
	EdgeCases               []string                  `json:"edge_cases,omitempty"`
	FailureScenarios        []string                  `json:"failure_scenarios,omitempty"`
	ProductOpportunities    []string                  `json:"product_opportunities,omitempty"`
	CreatedByModel          string                    `json:"created_by_model,omitempty"`
	CreatedByProvider       string                    `json:"created_by_provider,omitempty"`
	CreatedAt               time.Time                 `json:"created_at"`
}

// AuditReplayReport captures deterministic recomputation results from Phase 5 Audit Replay.
type AuditReplayReport struct {
	AuditID               string   `json:"audit_id"`
	Verified              bool     `json:"verified"`
	CheckedDecisions      int      `json:"checked_decisions"`
	CheckedBaselines      int      `json:"checked_baselines"`
	CheckedFindings       int      `json:"checked_findings"`
	CheckedEvidence       int      `json:"checked_evidence"`
	CheckedThreads        int      `json:"checked_threads"`
	Mismatches            []string `json:"mismatches,omitempty"`
	RecomputedStateDigest string   `json:"recomputed_state_digest"`
}

// ImprovementTaskStatus tracks the lifecycle of a server-verified engineering improvement task (Phase 6).
type ImprovementTaskStatus string

const (
	TaskOpen            ImprovementTaskStatus = "OPEN"
	TaskInProgress      ImprovementTaskStatus = "IN_PROGRESS"
	TaskImplemented     ImprovementTaskStatus = "IMPLEMENTED"
	TaskReReviewPending ImprovementTaskStatus = "RE_REVIEW_PENDING"
	TaskVerified        ImprovementTaskStatus = "VERIFIED"
	TaskRegressed       ImprovementTaskStatus = "REGRESSED"
	TaskDeferred        ImprovementTaskStatus = "DEFERRED"
)

func (s ImprovementTaskStatus) IsValid() bool {
	switch s {
	case TaskOpen, TaskInProgress, TaskImplemented, TaskReReviewPending, TaskVerified, TaskRegressed, TaskDeferred:
		return true
	default:
		return false
	}
}

// TaskVerificationMode declares whether executable verification commands apply to a task (F-010).
type TaskVerificationMode string

const (
	TaskVerifyServerCommandAndReview TaskVerificationMode = "server_command_and_review"
	TaskVerifyIndependentReviewOnly  TaskVerificationMode = "independent_review_only"
)

func (m TaskVerificationMode) IsValid() bool {
	switch m {
	case TaskVerifyServerCommandAndReview, TaskVerifyIndependentReviewOnly:
		return true
	default:
		return false
	}
}

// TaskVerificationProof records server-owned proof artifacts required to transition a task to VERIFIED (F-010).
type TaskVerificationProof struct {
	Kind                   string    `json:"kind"` // snapshot_delta | materialized_command | independent_rereview | commit_live_recheck
	SnapshotSHA            string    `json:"snapshot_sha"`
	TaskRevision           uint64    `json:"task_revision"`
	EvidenceRefID          string    `json:"evidence_ref_id,omitempty"`
	CommandID              string    `json:"command_id,omitempty"`
	Command                []string  `json:"command,omitempty"`
	ExitCode               *int      `json:"exit_code,omitempty"`
	OutputDigest           string    `json:"output_digest,omitempty"`
	ReReviewAuditID        string    `json:"re_review_audit_id,omitempty"`
	ReReviewRound          int       `json:"re_review_round,omitempty"`
	ReReviewVerdict        Verdict   `json:"re_review_verdict,omitempty"`
	ReReviewEffectiveModel string    `json:"re_review_effective_model,omitempty"`
	ServerObserved         bool      `json:"server_observed"`
	Summary                string    `json:"summary,omitempty"`
	RecordedAt             time.Time `json:"recorded_at"`
}

// TaskTransition is an append-only status transition record inside ImprovementTask.History.
type TaskTransition struct {
	FromStatus   ImprovementTaskStatus `json:"from_status,omitempty"`
	ToStatus     ImprovementTaskStatus `json:"to_status"`
	TaskRevision uint64                `json:"task_revision"`
	Actor        string                `json:"actor"` // primary | server
	Reason       string                `json:"reason,omitempty"`
	SnapshotSHA  string                `json:"snapshot_sha,omitempty"`
	RecordedAt   time.Time             `json:"recorded_at"`
}

// TaskVerificationMilestones tracks structured verification progress across code modification,
// test execution, and independent re-review for an ImprovementTask.
type TaskVerificationMilestones struct {
	CodeModified            bool       `json:"code_modified"`
	CodeModifiedSnapshotSHA string     `json:"code_modified_snapshot_sha,omitempty"`
	CodeModifiedRevision    int        `json:"code_modified_revision,omitempty"`
	CodeModifiedAt          *time.Time `json:"code_modified_at,omitempty"`
	TestsStatus             string     `json:"tests_status"` // "passed" | "not_run" | "not_applicable"
	TestsPassed             bool       `json:"tests_passed"`
	TestsMode               string     `json:"tests_mode,omitempty"` // "materialized_command" | "staged_confined" | "independent_review_only" | "not_run"
	TestsSnapshotSHA        string     `json:"tests_snapshot_sha,omitempty"`
	TestsRevision           int        `json:"tests_revision,omitempty"`
	TestsCommandIDs         []string   `json:"tests_command_ids,omitempty"`
	TestsPassedAt           *time.Time `json:"tests_passed_at,omitempty"`
	IndependentReviewPassed bool       `json:"independent_review_passed"`
	ReReviewAuditID         string     `json:"re_review_audit_id,omitempty"`
	ReviewerModel           string     `json:"reviewer_model,omitempty"`
	ReviewSnapshotSHA       string     `json:"review_snapshot_sha,omitempty"`
	ReviewRevision          int        `json:"review_revision,omitempty"`
	ReviewPassedAt          *time.Time `json:"review_passed_at,omitempty"`
	InvalidatedReason       string     `json:"invalidated_reason,omitempty"`
}

// TaskActionGuidance describes readiness, blockers, milestones, and recommended next step for one task.
type TaskActionGuidance struct {
	TaskID           string                      `json:"task_id"`
	Status           ImprovementTaskStatus       `json:"status"`
	Ready            bool                        `json:"ready"`
	BlockedBy        []string                    `json:"blocked_by,omitempty"`
	Milestones       *TaskVerificationMilestones `json:"milestones,omitempty"`
	NextStep         string                      `json:"next_step"`
	ReReviewPlanText string                      `json:"re_review_plan_text,omitempty"`
}

// TaskWorkflowCoordination summarizes DAG readiness, blockers, topological order, and per-task guidance.
type TaskWorkflowCoordination struct {
	ReadyTaskIDs     []string                      `json:"ready_task_ids,omitempty"`
	BlockedTasks     map[string][]string           `json:"blocked_tasks,omitempty"`
	TopologicalOrder []string                      `json:"topological_order,omitempty"`
	PerTaskGuidance  map[string]TaskActionGuidance `json:"per_task_guidance,omitempty"`
}

// TaskOriginClass constants classify the provenance of an ImprovementTask (Phase 9 / Phase 10).
const (
	TaskOriginVerifiedFinding            = "verified_finding"
	TaskOriginAcceptedDecision           = "accepted_decision"
	TaskOriginUserAuthorizedRequest      = "user_authorized_request"
	TaskOriginOptionalProductOpportunity = "optional_product_opportunity"
	TaskOriginUnclassifiedAgent          = "unclassified_agent"
)

// ImprovementTask represents an actionable engineering task derived from an accepted DecisionRecord (Phase 6).
type ImprovementTask struct {
	ID                               string                      `json:"id"`
	AuditID                          string                      `json:"audit_id"`
	Revision                         uint64                      `json:"revision"`
	Title                            string                      `json:"title"`
	Description                      string                      `json:"description,omitempty"`
	DecisionID                       string                      `json:"decision_id,omitempty"`
	FindingIDs                       []string                    `json:"finding_ids,omitempty"`
	DependsOnTaskIDs                 []string                    `json:"depends_on_task_ids,omitempty"`
	AffectedFiles                    []string                    `json:"affected_files,omitempty"`
	AcceptedSolutionKeys             []string                    `json:"accepted_solution_keys,omitempty"`
	TaskOriginClass                  string                      `json:"task_origin_class,omitempty"` // "verified_finding" | "accepted_decision" | "user_authorized_request" | "optional_product_opportunity" | "unclassified_agent"
	ObjectiveGrantID                 string                      `json:"objective_grant_id,omitempty"`
	ObjectiveSummary                 string                      `json:"objective_summary,omitempty"`
	UserSelectedOpportunity          bool                        `json:"user_selected_opportunity,omitempty"`
	SourceOpportunityID              string                      `json:"source_opportunity_id,omitempty"`
	RecommendationBucket             RecommendationBucket        `json:"recommendation_bucket,omitempty"`
	OptionalProductOpportunity       bool                        `json:"optional_product_opportunity,omitempty"`
	OptionalOpportunityOptInVerified bool                        `json:"optional_opportunity_opt_in_verified,omitempty"`
	OptionalOpportunityOptInDigest   string                      `json:"optional_opportunity_opt_in_digest,omitempty"`
	OptionalOpportunityOptInAt       string                      `json:"optional_opportunity_opt_in_at,omitempty"`
	OriginScopeFiles                 []string                    `json:"origin_scope_files,omitempty"`
	VerificationMode                 TaskVerificationMode        `json:"verification_mode"`
	VerifyCommandIDs                 []string                    `json:"verify_command_ids,omitempty"`
	BaselineSnapshotSHA              string                      `json:"baseline_snapshot_sha,omitempty"`
	BaselineSnapshotFormat           string                      `json:"baseline_snapshot_format,omitempty"`
	BaselineFileHashes               map[string]string           `json:"baseline_file_hashes,omitempty"`
	BaselineMetadataHashes           map[string]string           `json:"baseline_metadata_hashes,omitempty"`
	ImplementedSnapshotSHA           string                      `json:"implemented_snapshot_sha,omitempty"`
	ImplementedSnapshotFormat        string                      `json:"implemented_snapshot_format,omitempty"`
	ImplementedFileHashes            map[string]string           `json:"implemented_file_hashes,omitempty"`
	ImplementedMetadataHashes        map[string]string           `json:"implemented_metadata_hashes,omitempty"`
	ReReviewAuditID                  string                      `json:"re_review_audit_id,omitempty"`
	ReReviewRound                    int                         `json:"re_review_round,omitempty"`
	ReReviewEffectiveModel           string                      `json:"re_review_effective_model,omitempty"`
	Status                           ImprovementTaskStatus       `json:"status"`
	HostLifecycleStatus              string                      `json:"host_lifecycle_status,omitempty"` // "" | "active" | "paused" | "cancelled"
	HostLifecycleReason              string                      `json:"host_lifecycle_reason,omitempty"`
	Milestones                       *TaskVerificationMilestones `json:"milestones,omitempty"`
	DriftDetected                    bool                        `json:"drift_detected,omitempty"`
	DriftReason                      string                      `json:"drift_reason,omitempty"`
	VerificationProofs               []TaskVerificationProof     `json:"verification_proofs,omitempty"`
	History                          []TaskTransition            `json:"history,omitempty"`
	ActiveExecution                  *TaskExecutionAttempt       `json:"active_execution,omitempty"`
	ExecutionHistory                 []TaskExecutionAttempt      `json:"execution_history,omitempty"`
	CreatedAt                        time.Time                   `json:"created_at"`
	UpdatedAt                        time.Time                   `json:"updated_at"`
}

// TaskExecutionStatus tracks the staged autonomous execution lifecycle of a task attempt (Phase 4).
type TaskExecutionStatus string

const (
	TaskExecPlanned              TaskExecutionStatus = "PLANNED"
	TaskExecStaged               TaskExecutionStatus = "STAGED"
	TaskExecTested               TaskExecutionStatus = "TESTED"
	TaskExecAwaitingConfirmation TaskExecutionStatus = "AWAITING_CONFIRMATION"
	TaskExecPromoting            TaskExecutionStatus = "PROMOTING"
	TaskExecPromoted             TaskExecutionStatus = "PROMOTED"
	TaskExecPaused               TaskExecutionStatus = "PAUSED"
	TaskExecCancelled            TaskExecutionStatus = "CANCELLED"
	TaskExecRolledBack           TaskExecutionStatus = "ROLLED_BACK"
	TaskExecRollbackConflict     TaskExecutionStatus = "ROLLBACK_CONFLICT"
	TaskExecPromotionInterrupted TaskExecutionStatus = "PROMOTION_INTERRUPTED"
	TaskExecInterrupted          TaskExecutionStatus = "INTERRUPTED"
	TaskExecFailed               TaskExecutionStatus = "FAILED"
)

// AllTaskExecutionStatuses returns all 13 supported TaskExecutionStatus values in canonical order.
func AllTaskExecutionStatuses() []TaskExecutionStatus {
	return []TaskExecutionStatus{
		TaskExecPlanned,
		TaskExecStaged,
		TaskExecTested,
		TaskExecAwaitingConfirmation,
		TaskExecPromoting,
		TaskExecPromoted,
		TaskExecPaused,
		TaskExecCancelled,
		TaskExecRolledBack,
		TaskExecRollbackConflict,
		TaskExecPromotionInterrupted,
		TaskExecInterrupted,
		TaskExecFailed,
	}
}

// IsValid reports whether s is a recognized TaskExecutionStatus.
func (s TaskExecutionStatus) IsValid() bool {
	switch s {
	case TaskExecPlanned,
		TaskExecStaged,
		TaskExecTested,
		TaskExecAwaitingConfirmation,
		TaskExecPromoting,
		TaskExecPromoted,
		TaskExecPaused,
		TaskExecCancelled,
		TaskExecRolledBack,
		TaskExecRollbackConflict,
		TaskExecPromotionInterrupted,
		TaskExecInterrupted,
		TaskExecFailed:
		return true
	default:
		return false
	}
}

// FileEditOp describes a single staged file mutation inside a TaskExecutionPlan or TaskExecutionAttempt.
type FileEditOp struct {
	Path               string `json:"path"`
	Action             string `json:"action"` // "create" | "modify" | "delete"
	Content            string `json:"content,omitempty"`
	ExpectedBaseSHA256 string `json:"expected_base_sha256,omitempty"`
}

// TaskExecutionPlan captures the planned staged edits, verification commands, and consequential flags for an attempt.
type TaskExecutionPlan struct {
	AttemptID            string       `json:"attempt_id"`
	TaskID               string       `json:"task_id"`
	TaskRevision         int          `json:"task_revision"`
	Summary              string       `json:"summary,omitempty"`
	TargetPaths          []string     `json:"target_paths,omitempty"`
	Edits                []FileEditOp `json:"edits,omitempty"`
	VerifyCommandIDs     []string     `json:"verify_command_ids,omitempty"`
	ConsequentialReasons []string     `json:"consequential_reasons,omitempty"`
	RequiresConfirmation bool         `json:"requires_confirmation,omitempty"`
	CreatedAt            time.Time    `json:"created_at"`
}

// TaskApprovalRecord records an out-of-band operator approval for collaborative task execution (F-011).
type TaskApprovalRecord struct {
	ApprovalID          string    `json:"approval_id"`
	WorkspaceHash       string    `json:"workspace_hash"`
	CanonicalWorkspace  string    `json:"canonical_workspace"`
	AuditID             string    `json:"audit_id"`
	TaskID              string    `json:"task_id"`
	TaskRevision        int       `json:"task_revision"`
	AffectedFilesDigest string    `json:"affected_files_digest"`
	OptInOptional       bool      `json:"opt_in_optional,omitempty"`
	TaskOriginClass     string    `json:"task_origin_class,omitempty"`
	ScopeFiles          []string  `json:"scope_files,omitempty"`
	ApprovedBy          string    `json:"approved_by"`
	Reason              string    `json:"reason"`
	ApprovedAt          time.Time `json:"approved_at"`
	ExpiresAt           time.Time `json:"expires_at"`
	RecordDigest        string    `json:"record_digest"`
}

// ConsequentialConfirmationRecord records an out-of-band immutable patch-bound operator confirmation (F-011).
type ConsequentialConfirmationRecord struct {
	ConfirmationID             string    `json:"confirmation_id"`
	WorkspaceHash              string    `json:"workspace_hash"`
	CanonicalWorkspace         string    `json:"canonical_workspace"`
	AuditID                    string    `json:"audit_id"`
	TaskID                     string    `json:"task_id"`
	TaskRevision               int       `json:"task_revision"`
	ExecutionAttemptID         string    `json:"execution_attempt_id"`
	PreWriteBaseManifestSHA256 string    `json:"pre_write_base_manifest_sha256"`
	ImmutableStagedPatchSHA256 string    `json:"immutable_staged_patch_sha256"`
	OperationKind              string    `json:"operation_kind"`
	TargetPathsDigest          string    `json:"target_paths_digest"`
	ApprovedBy                 string    `json:"approved_by"`
	Reason                     string    `json:"reason"`
	ConfirmedAt                time.Time `json:"confirmed_at"`
	ExpiresAt                  time.Time `json:"expires_at"`
	RecordDigest               string    `json:"record_digest"`
}

// PromotionIntentStatus tracks the durable promotion write-ahead intent state (F-013).
type PromotionIntentStatus string

const (
	PromotionIntentPromoting        PromotionIntentStatus = "PROMOTING"
	PromotionIntentCommitted        PromotionIntentStatus = "COMMITTED"
	PromotionIntentInterrupted      PromotionIntentStatus = "PROMOTION_INTERRUPTED"
	PromotionIntentRolledBack       PromotionIntentStatus = "ROLLED_BACK"
	PromotionIntentRollbackConflict PromotionIntentStatus = "ROLLBACK_CONFLICT"
)

// IsValid reports whether s is a recognized PromotionIntentStatus.
func (s PromotionIntentStatus) IsValid() bool {
	switch s {
	case PromotionIntentPromoting,
		PromotionIntentCommitted,
		PromotionIntentInterrupted,
		PromotionIntentRolledBack,
		PromotionIntentRollbackConflict:
		return true
	default:
		return false
	}
}

// PromotionIntent records durable pre-write promotion state and hashes for crash-safe recovery (F-013).
type PromotionIntent struct {
	AttemptID               string                `json:"attempt_id"`
	WorkspaceHash           string                `json:"workspace_hash"`
	AuditID                 string                `json:"audit_id"`
	TaskID                  string                `json:"task_id"`
	TaskRevision            int                   `json:"task_revision"`
	OwnerPID                int                   `json:"owner_pid"`
	Status                  PromotionIntentStatus `json:"status"`
	TargetFiles             []string              `json:"target_files,omitempty"`
	PreWriteHashes          map[string]string     `json:"pre_write_hashes,omitempty"`
	ExpectedPostWriteHashes map[string]string     `json:"expected_post_write_hashes,omitempty"`
	ExpectedPostWriteModes  map[string]uint32     `json:"expected_post_write_modes,omitempty"`
	BackupBundlePath        string                `json:"backup_bundle_path,omitempty"`
	BackupBundleSHA256      string                `json:"backup_bundle_sha256,omitempty"`
	StartedAt               time.Time             `json:"started_at"`
	UpdatedAt               time.Time             `json:"updated_at"`
}

// PromotionRecoveryEntry classifies a single target path's live state during interrupted-promotion recovery.
type PromotionRecoveryEntry struct {
	Path            string `json:"path"`
	Classification  string `json:"classification"` // "UNCHANGED" | "APPLIED" | "CONFLICTED"
	PreWriteSHA     string `json:"pre_write_sha,omitempty"`
	ExpectedPostSHA string `json:"expected_post_sha,omitempty"`
	LiveSHA         string `json:"live_sha,omitempty"`
}

// TaskExecutionAttempt tracks one staged execution and promotion attempt for an ImprovementTask.
type TaskExecutionAttempt struct {
	AttemptID              string                   `json:"attempt_id"`
	TaskID                 string                   `json:"task_id"`
	TaskRevision           int                      `json:"task_revision"`
	AutonomyMode           string                   `json:"autonomy_mode"`
	Status                 TaskExecutionStatus      `json:"status"`
	StagingDir             string                   `json:"staging_dir,omitempty"`
	BaseManifestSHA256     string                   `json:"base_manifest_sha256,omitempty"`
	StagedPatchSHA256      string                   `json:"staged_patch_sha256,omitempty"`
	TargetFiles            []string                 `json:"target_files,omitempty"`
	Edits                  []FileEditOp             `json:"edits,omitempty"`
	VerifyCommandIDs       []string                 `json:"verify_command_ids,omitempty"`
	CommandResults         []ExecutedCommandResult  `json:"command_results,omitempty"`
	DiagnosisIterations    int                      `json:"diagnosis_iterations,omitempty"`
	MaxDiagnosisIterations int                      `json:"max_diagnosis_iterations,omitempty"`
	ConsequentialReasons   []string                 `json:"consequential_reasons,omitempty"`
	ConfirmationRequired   bool                     `json:"confirmation_required,omitempty"`
	ConfirmationID         string                   `json:"confirmation_id,omitempty"`
	ApprovalID             string                   `json:"approval_id,omitempty"`
	PromotionIntent        *PromotionIntent         `json:"promotion_intent,omitempty"`
	RecoveryEntries        []PromotionRecoveryEntry `json:"recovery_entries,omitempty"`
	Warnings               []string                 `json:"warnings,omitempty"`
	LastError              string                   `json:"last_error,omitempty"`
	StartedAt              time.Time                `json:"started_at"`
	UpdatedAt              time.Time                `json:"updated_at"`
	CompletedAt            *time.Time               `json:"completed_at,omitempty"`
}

// WorkspaceExecutionLeaseStatus tracks whether a workspace execution lease is active or quarantined.
type WorkspaceExecutionLeaseStatus string

const (
	WorkspaceLeaseActive      WorkspaceExecutionLeaseStatus = "ACTIVE"
	WorkspaceLeaseQuarantined WorkspaceExecutionLeaseStatus = "QUARANTINED"
)

// IsValid reports whether s is a recognized WorkspaceExecutionLeaseStatus.
func (s WorkspaceExecutionLeaseStatus) IsValid() bool {
	switch s {
	case WorkspaceLeaseActive, WorkspaceLeaseQuarantined:
		return true
	default:
		return false
	}
}

// WorkspaceExecutionLease enforces exclusive task execution per workspace with crash quarantine support.
type WorkspaceExecutionLease struct {
	WorkspaceHash      string                        `json:"workspace_hash"`
	CanonicalWorkspace string                        `json:"canonical_workspace"`
	OwnerPID           int                           `json:"owner_pid"`
	OwnerToken         string                        `json:"owner_token,omitempty"`
	AuditID            string                        `json:"audit_id"`
	TaskID             string                        `json:"task_id"`
	AttemptID          string                        `json:"attempt_id"`
	Status             WorkspaceExecutionLeaseStatus `json:"status"`
	QuarantinedReason  string                        `json:"quarantined_reason,omitempty"`
	PromotionIntent    *PromotionIntent              `json:"promotion_intent,omitempty"`
	RecoveryToken      string                        `json:"recovery_token,omitempty"`
	RecoveryPID        int                           `json:"recovery_pid,omitempty"`
	RecoveryAttemptID  string                        `json:"recovery_attempt_id,omitempty"`
	RecoveryAcquiredAt *time.Time                    `json:"recovery_acquired_at,omitempty"`
	RollbackStarted    bool                          `json:"rollback_started,omitempty"`
	AcquiredAt         time.Time                     `json:"acquired_at"`
	HeartbeatAt        time.Time                     `json:"heartbeat_at"`
	LeaseTTLSeconds    int                           `json:"lease_ttl_seconds"`
}

// ObjectiveGrantSchemaVersion identifies the on-disk schema version of ObjectiveGrantRecord (Phase 10).
const ObjectiveGrantSchemaVersion = "objective_grant_v1"

// ObjectiveGrantRecord records a trusted, container- and session-bound user objective grant
// authorizing ordinary scoped task work without repeated per-task approval (Phase 10, W1).
type ObjectiveGrantRecord struct {
	SchemaVersion          string     `json:"schema_version"`
	GrantID                string     `json:"grant_id"`
	DefaultAuditID         string     `json:"default_audit_id"`
	AllowedAuditIDs        []string   `json:"allowed_audit_ids,omitempty"`
	HostSessionID          string     `json:"host_session_id,omitempty"`
	WorkspaceHash          string     `json:"workspace_hash"`
	WorkspacePath          string     `json:"workspace_path"`
	ObjectiveSummary       string     `json:"objective_summary"`
	PromptDigest           string     `json:"prompt_digest"`
	AllowedScopePaths      []string   `json:"allowed_scope_paths,omitempty"`
	SelectedOpportunityIDs []string   `json:"selected_opportunity_ids,omitempty"`
	IssuedBy               string     `json:"issued_by"`   // host_authenticated_launcher | operator_tty
	HostFormat             string     `json:"host_format"` // antigravity | claude | codex | tty
	IssuedAt               time.Time  `json:"issued_at"`
	ExpiresAt              time.Time  `json:"expires_at"`
	Revoked                bool       `json:"revoked,omitempty"`
	RevokedAt              *time.Time `json:"revoked_at,omitempty"`
	RevokeReason           string     `json:"revoke_reason,omitempty"`
	RecordDigest           string     `json:"record_digest"`
}
