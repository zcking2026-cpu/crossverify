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

// DecisionRecord is an append-only, digest-bound engineering decision record (Phase 3).
type DecisionRecord struct {
	ID                   string          `json:"id"`
	AuditID              string          `json:"audit_id"`
	ThreadID             string          `json:"thread_id,omitempty"`
	FindingIDs           []string        `json:"finding_ids,omitempty"`
	ProposalIDs          []string        `json:"proposal_ids,omitempty"`
	Outcome              DecisionOutcome `json:"outcome"`
	Rationale            string          `json:"rationale"`
	AcceptedRisks        []string        `json:"accepted_risks,omitempty"`
	RejectedAlternatives []string        `json:"rejected_alternatives,omitempty"`
	SnapshotSHA          string          `json:"snapshot_sha,omitempty"`
	SupersedesDecisionID string          `json:"supersedes_decision_id,omitempty"`
	Author               string          `json:"author,omitempty"`
	RecordDigest         string          `json:"record_digest"`
	CreatedAt            time.Time       `json:"created_at"`
}

// BaselineRequirementItem captures one independently extracted requirement before seeing primary rationale (Phase 4).
type BaselineRequirementItem struct {
	ID                  string           `json:"id"`
	Title               string           `json:"title"`
	Description         string           `json:"description"`
	Class               RequirementClass `json:"class"` // EXPLICIT | IMPLIED | OPTIONAL | NEEDS_CLARIFICATION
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

// ImprovementTask represents an actionable engineering task derived from an accepted DecisionRecord (Phase 6).
type ImprovementTask struct {
	ID                       string                  `json:"id"`
	AuditID                  string                  `json:"audit_id"`
	Revision                 uint64                  `json:"revision"`
	Title                    string                  `json:"title"`
	Description              string                  `json:"description,omitempty"`
	DecisionID               string                  `json:"decision_id,omitempty"`
	FindingIDs               []string                `json:"finding_ids,omitempty"`
	DependsOnTaskIDs         []string                `json:"depends_on_task_ids,omitempty"`
	AffectedFiles            []string                `json:"affected_files,omitempty"`
	VerificationMode         TaskVerificationMode    `json:"verification_mode"`
	VerifyCommandIDs         []string                `json:"verify_command_ids,omitempty"`
	BaselineSnapshotSHA      string                  `json:"baseline_snapshot_sha,omitempty"`
	BaselineFileHashes       map[string]string       `json:"baseline_file_hashes,omitempty"`
	ImplementedSnapshotSHA   string                  `json:"implemented_snapshot_sha,omitempty"`
	ImplementedFileHashes    map[string]string       `json:"implemented_file_hashes,omitempty"`
	ReReviewAuditID          string                  `json:"re_review_audit_id,omitempty"`
	ReReviewRound            int                     `json:"re_review_round,omitempty"`
	ReReviewEffectiveModel   string                  `json:"re_review_effective_model,omitempty"`
	Status                   ImprovementTaskStatus   `json:"status"`
	DriftDetected            bool                    `json:"drift_detected,omitempty"`
	DriftReason              string                  `json:"drift_reason,omitempty"`
	VerificationProofs       []TaskVerificationProof `json:"verification_proofs,omitempty"`
	History                  []TaskTransition        `json:"history,omitempty"`
	CreatedAt                time.Time               `json:"created_at"`
	UpdatedAt                time.Time               `json:"updated_at"`
}
