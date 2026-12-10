package types

import (
	"fmt"
	"strings"
	"time"
)

// CollaborationState is the orthogonal 14-state audit-level collaboration UX lifecycle.
// It is intentionally separate from JobStatus (which tracks core verification worker runs).
type CollaborationState string

const (
	CollabReviewPending         CollaborationState = "REVIEW_PENDING"
	CollabReviewRunning         CollaborationState = "REVIEW_RUNNING"
	CollabFindingsAvailable     CollaborationState = "FINDINGS_AVAILABLE"
	CollabDiscussionPending     CollaborationState = "DISCUSSION_PENDING"
	CollabDiscussionActive      CollaborationState = "DISCUSSION_ACTIVE"
	CollabVerificationRunning   CollaborationState = "VERIFICATION_RUNNING"
	CollabDecisionPending       CollaborationState = "DECISION_PENDING"
	CollabImprovementPending    CollaborationState = "IMPROVEMENT_PENDING"
	CollabImplementationRunning CollaborationState = "IMPLEMENTATION_RUNNING"
	CollabReReviewPending       CollaborationState = "RE_REVIEW_PENDING"
	CollabVerified              CollaborationState = "VERIFIED"
	CollabUnresolved            CollaborationState = "UNRESOLVED"
	CollabFailed                CollaborationState = "FAILED"
	CollabCancelled             CollaborationState = "CANCELLED"
)

// AllCollaborationStates returns all 14 valid CollaborationState values in canonical order.
func AllCollaborationStates() []CollaborationState {
	return []CollaborationState{
		CollabReviewPending,
		CollabReviewRunning,
		CollabFindingsAvailable,
		CollabDiscussionPending,
		CollabDiscussionActive,
		CollabVerificationRunning,
		CollabDecisionPending,
		CollabImprovementPending,
		CollabImplementationRunning,
		CollabReReviewPending,
		CollabVerified,
		CollabUnresolved,
		CollabFailed,
		CollabCancelled,
	}
}

func (s CollaborationState) IsValid() bool {
	switch s {
	case CollabReviewPending,
		CollabReviewRunning,
		CollabFindingsAvailable,
		CollabDiscussionPending,
		CollabDiscussionActive,
		CollabVerificationRunning,
		CollabDecisionPending,
		CollabImprovementPending,
		CollabImplementationRunning,
		CollabReReviewPending,
		CollabVerified,
		CollabUnresolved,
		CollabFailed,
		CollabCancelled:
		return true
	default:
		return false
	}
}

// ThreadStatus is strictly thread-scoped (STALLED is a thread state, never a CollaborationState).
type ThreadStatus string

const (
	ThreadOpen       ThreadStatus = "OPEN"
	ThreadConverged  ThreadStatus = "CONVERGED"
	ThreadStalled    ThreadStatus = "STALLED"
	ThreadUnresolved ThreadStatus = "UNRESOLVED"
	ThreadDecided    ThreadStatus = "DECIDED"
)

func (t ThreadStatus) IsValid() bool {
	switch t {
	case ThreadOpen, ThreadConverged, ThreadStalled, ThreadUnresolved, ThreadDecided:
		return true
	default:
		return false
	}
}

// FindingCategory classifies engineering findings across 14 structured domains (advisory for Gate v2.0).
type FindingCategory string

const (
	CategoryBug                FindingCategory = "BUG"
	CategoryMissingFeature     FindingCategory = "MISSING_FEATURE"
	CategoryRequirementGap     FindingCategory = "REQUIREMENT_GAP"
	CategoryWorkflowGap        FindingCategory = "WORKFLOW_GAP"
	CategoryBusinessRuleGap    FindingCategory = "BUSINESS_RULE_GAP"
	CategoryEdgeCase           FindingCategory = "EDGE_CASE"
	CategoryUXIssue            FindingCategory = "UX_ISSUE"
	CategoryDesignFlaw         FindingCategory = "DESIGN_FLAW"
	CategorySecurity           FindingCategory = "SECURITY"
	CategoryReliability        FindingCategory = "RELIABILITY"
	CategoryPerformance        FindingCategory = "PERFORMANCE"
	CategoryTestGap            FindingCategory = "TEST_GAP"
	CategoryDocumentationGap   FindingCategory = "DOCUMENTATION_GAP"
	CategoryProductOpportunity FindingCategory = "PRODUCT_OPPORTUNITY"
)

// AllFindingCategories returns all 14 supported FindingCategory values.
func AllFindingCategories() []FindingCategory {
	return []FindingCategory{
		CategoryBug,
		CategoryMissingFeature,
		CategoryRequirementGap,
		CategoryWorkflowGap,
		CategoryBusinessRuleGap,
		CategoryEdgeCase,
		CategoryUXIssue,
		CategoryDesignFlaw,
		CategorySecurity,
		CategoryReliability,
		CategoryPerformance,
		CategoryTestGap,
		CategoryDocumentationGap,
		CategoryProductOpportunity,
	}
}

func (c FindingCategory) IsValid() bool {
	switch c {
	case CategoryBug,
		CategoryMissingFeature,
		CategoryRequirementGap,
		CategoryWorkflowGap,
		CategoryBusinessRuleGap,
		CategoryEdgeCase,
		CategoryUXIssue,
		CategoryDesignFlaw,
		CategorySecurity,
		CategoryReliability,
		CategoryPerformance,
		CategoryTestGap,
		CategoryDocumentationGap,
		CategoryProductOpportunity:
		return true
	default:
		return false
	}
}

// RequirementClass distinguishes explicit, implied, optional, and ambiguous scope (strictly advisory for Gate v2.0).
type RequirementClass string

const (
	ReqExplicit           RequirementClass = "EXPLICIT"
	ReqImplied            RequirementClass = "IMPLIED"
	ReqOptional           RequirementClass = "OPTIONAL"
	ReqNeedsClarification RequirementClass = "NEEDS_CLARIFICATION"
)

func (r RequirementClass) IsValid() bool {
	switch r {
	case ReqExplicit, ReqImplied, ReqOptional, ReqNeedsClarification:
		return true
	default:
		return false
	}
}

// ValidationState tracks server-observed evidence verification status for a canonical finding.
type ValidationState string

const (
	ValidationPending            ValidationState = "PENDING"
	ValidationConfirmed          ValidationState = "CONFIRMED"
	ValidationRejected           ValidationState = "REJECTED"
	ValidationPartiallyConfirmed ValidationState = "PARTIALLY_CONFIRMED"
	ValidationUnknown            ValidationState = "UNKNOWN"
)

// IsQualifyingServerVerified returns true ONLY for terminal evidence-backed states,
// explicitly excluding PENDING and UNKNOWN (F-005).
func (v ValidationState) IsQualifyingServerVerified() bool {
	switch v {
	case ValidationConfirmed, ValidationPartiallyConfirmed, ValidationRejected:
		return true
	default:
		return false
	}
}

func (v ValidationState) IsValid() bool {
	switch v {
	case ValidationPending, ValidationConfirmed, ValidationRejected, ValidationPartiallyConfirmed, ValidationUnknown:
		return true
	default:
		return false
	}
}

// FormatCanonicalFindingID constructs a deterministic, claim-unique server-owned finding identity (F-015).
//   - reviewer:   fnd:r<round>:<reviewer_alias>:<raw_id>#<seq>
//   - baseline:   fnd:baseline:<baseline_id>:<item_id>#<seq>
//   - discussion: fnd:discuss:<thread_id>:m<msg_seq>:<local_id>#<seq>
func FormatCanonicalFindingID(originType, scopeA, scopeB, rawID string, seq int) string {
	if seq <= 0 {
		seq = 1
	}
	cleanRaw := strings.TrimSpace(rawID)
	if cleanRaw == "" {
		cleanRaw = "UNSPECIFIED"
	}
	switch strings.ToLower(strings.TrimSpace(originType)) {
	case "baseline":
		return fmt.Sprintf("fnd:baseline:%s:%s#%d", strings.TrimSpace(scopeA), cleanRaw, seq)
	case "discussion":
		return fmt.Sprintf("fnd:discuss:%s:%s:%s#%d", strings.TrimSpace(scopeA), strings.TrimSpace(scopeB), cleanRaw, seq)
	default:
		return fmt.Sprintf("fnd:%s:%s:%s#%d", strings.TrimSpace(scopeA), strings.TrimSpace(scopeB), cleanRaw, seq)
	}
}

// FindingLineage records full provenance for a canonical finding while preserving
// identical raw IDs across reviewers AND conflicting same-slot claims (INV-6, F-015).
type FindingLineage struct {
	CanonicalID        string `json:"canonical_id"`
	RawID              string `json:"raw_id"`
	DisplayID          string `json:"display_id"`
	ClaimLocation      string `json:"claim_location,omitempty"`
	ClaimOptionID      string `json:"claim_option_id,omitempty"`
	OriginType         string `json:"origin_type"` // reviewer | baseline | discussion
	ReviewerAlias      string `json:"reviewer_alias,omitempty"`
	SourceRound        int    `json:"source_round,omitempty"`
	SynthesizedID      string `json:"synthesized_id,omitempty"`
	CorrelationGroupID string `json:"correlation_group_id,omitempty"`
	PriorCanonicalID   string `json:"prior_canonical_id,omitempty"`
}

// FindingEnrichment stores extended 10X collaboration metadata outside comparable types.Finding (F-011).
// Strictly advisory for code_delivery Gate Rules 1-3 under PolicyVersion v2.0 (F-001, INV-1).
type FindingEnrichment struct {
	FindingID              string                  `json:"finding_id"` // CanonicalFindingID
	Lineage                FindingLineage          `json:"lineage"`
	Stage                  int                     `json:"stage,omitempty"`
	Severity               Severity                `json:"severity,omitempty"`
	Status                 FindingStatus           `json:"status,omitempty"`
	Summary                string                  `json:"summary,omitempty"`
	ClaimEvidence          string                  `json:"claim_evidence,omitempty"`
	Category               FindingCategory         `json:"category,omitempty"`
	RequirementClass       RequirementClass        `json:"requirement_class,omitempty"`
	Confidence             float64                 `json:"confidence,omitempty"`
	DiscoveryOrigin        string                  `json:"discovery_origin,omitempty"`
	ExpectedBehavior       string                  `json:"expected_behavior,omitempty"`
	ActualBehavior         string                  `json:"actual_behavior,omitempty"`
	RootCause              string                  `json:"root_cause,omitempty"`
	UserImpact             string                  `json:"user_impact,omitempty"`
	EvidenceRefs           []string                `json:"evidence_refs,omitempty"`
	AffectedFiles          []string                `json:"affected_files,omitempty"`
	ReproductionSteps      []string                `json:"reproduction_steps,omitempty"`
	VerificationCheck      *FindingValidationCheck `json:"verification_check,omitempty"`
	ValidationState        ValidationState         `json:"validation_state"`
	ValidationReason       string                  `json:"validation_reason,omitempty"`
	ValidationUpdatedAt    time.Time               `json:"validation_updated_at,omitempty"`
	ValidationSnapshotSHA  string                  `json:"validation_snapshot_sha,omitempty"`
	ClusterID              string                  `json:"cluster_id,omitempty"`
	RelatedFindingIDs      []string                `json:"related_finding_ids,omitempty"`
	ConflictWithFindingIDs []string                `json:"conflict_with_finding_ids,omitempty"`
	RelationKind           FindingRelationKind     `json:"relation_kind,omitempty"`
	EpistemicTier          EpistemicTier           `json:"epistemic_tier,omitempty"`
	Assumptions            []string                `json:"assumptions,omitempty"`
}

// EvidenceKind categorizes a server-owned or cited piece of verification evidence.
type EvidenceKind string

const (
	EvidenceFileSpan      EvidenceKind = "file_span"
	EvidenceGitDiff       EvidenceKind = "git_diff"
	EvidenceVerifyCommand EvidenceKind = "verify_command"
	EvidenceStaticCheck   EvidenceKind = "static_check"
	EvidenceReproduction  EvidenceKind = "reproduction"
	EvidenceReviewRound   EvidenceKind = "review_round"
)

// EvidenceReference is an append-only verification evidence record stored in collab/<auditID>.json.
type EvidenceReference struct {
	ID             string       `json:"id"`
	Kind           EvidenceKind `json:"kind"`
	FindingIDs     []string     `json:"finding_ids,omitempty"`
	Path           string       `json:"path,omitempty"`
	StartLine      int          `json:"start_line,omitempty"`
	EndLine        int          `json:"end_line,omitempty"`
	ContentSHA256  string       `json:"content_sha256,omitempty"`
	SnapshotSHA    string       `json:"snapshot_sha,omitempty"`
	CommandID      string       `json:"command_id,omitempty"`
	Command        []string     `json:"command,omitempty"`
	ExitCode       *int         `json:"exit_code,omitempty"`
	OutputDigest   string       `json:"output_digest,omitempty"`
	Summary        string       `json:"summary,omitempty"`
	ServerObserved bool         `json:"server_observed"`
	ClaimVerified  bool         `json:"claim_verified,omitempty"`
	ProofSource    string       `json:"proof_source,omitempty"` // finding_check | ad_hoc_probe | file_span | global_command
	CheckSummary   string       `json:"check_summary,omitempty"`
	CheckDigest    string       `json:"check_digest,omitempty"`
	CreatedBy      string       `json:"created_by,omitempty"`
	CreatedAt      time.Time    `json:"created_at"`
}

// FindingValidationCheck binds an explicit claim-specific visible-content predicate
// or finding-scoped trusted command expectation to a single finding for CONFIRMED promotion.
type FindingValidationCheck struct {
	FindingID          string `json:"finding_id"`
	ExpectedSubstring  string `json:"expected_substring,omitempty"`
	ForbiddenSubstring string `json:"forbidden_substring,omitempty"`
	CommandID          string `json:"command_id,omitempty"`
	ExpectedExitCode   *int   `json:"expected_exit_code,omitempty"`
	ExpectNonZeroExit  bool   `json:"expect_nonzero_exit,omitempty"`
	ExpectedOutput     string `json:"expected_output,omitempty"`
}

// DiscussionStance identifies the structured technical position of a DiscussionMessage.
type DiscussionStance string

const (
	StanceClaim     DiscussionStance = "CLAIM"
	StanceChallenge DiscussionStance = "CHALLENGE"
	StanceDefend    DiscussionStance = "DEFEND"
	StanceRevise    DiscussionStance = "REVISE"
	StanceWithdraw  DiscussionStance = "WITHDRAW"
	StancePropose   DiscussionStance = "PROPOSE"
	StanceCounter   DiscussionStance = "COUNTER"
	StanceVerify    DiscussionStance = "VERIFY"
	StanceSummarize DiscussionStance = "SUMMARIZE"
	StancePark      DiscussionStance = "PARK"
)

// TechnicalProposal records a concrete architectural or implementation alternative raised during debate.
type TechnicalProposal struct {
	ID             string                 `json:"id"`
	ThreadID       string                 `json:"thread_id"`
	Author         string                 `json:"author"`
	AuthorType     string                 `json:"author_type"` // primary | reviewer | system
	Title          string                 `json:"title"`
	Summary        string                 `json:"summary"`
	Approach       string                 `json:"approach,omitempty"`
	Tradeoffs      string                 `json:"tradeoffs,omitempty"`
	Risks          string                 `json:"risks,omitempty"`
	EffortEstimate string                 `json:"effort_estimate,omitempty"`
	AffectedFiles  []string               `json:"affected_files,omitempty"`
	EvidenceRefs   []string               `json:"evidence_refs,omitempty"`
	Evaluation     *AlternativeEvaluation `json:"evaluation,omitempty"`
	Status         string                 `json:"status"` // PROPOSED | COUNTERED | ACCEPTED | REJECTED | SUPERSEDED
	Revision       int                    `json:"revision"`
	CreatedAt      time.Time              `json:"created_at"`
}

// DiscussionMessage is an immutable turn within a bounded DiscussionThread.
type DiscussionMessage struct {
	ID                  string           `json:"id"`
	ThreadID            string           `json:"thread_id"`
	Sequence            int              `json:"sequence"`
	Round               int              `json:"round"`
	Author              string           `json:"author"`
	AuthorType          string           `json:"author_type"` // primary | reviewer | verifier | system
	RoleID              string           `json:"role_id,omitempty"`
	Stance              DiscussionStance `json:"stance"`
	Content             string           `json:"content"`
	EvidenceRefs        []string         `json:"evidence_refs,omitempty"`
	ProposalIDs         []string         `json:"proposal_ids,omitempty"`
	ConclusionChanged   bool             `json:"conclusion_changed,omitempty"`
	Interrupted         bool             `json:"interrupted,omitempty"`
	NoveltyKeys         []string         `json:"novelty_keys,omitempty"`
	ResolvedConflictIDs []string         `json:"resolved_conflict_ids,omitempty"`
	CreatedAt           time.Time        `json:"created_at"`
}

// ThreadSummary is a lossless 5-slot structured summary preserving technical substance without bloat.
type ThreadSummary struct {
	OriginalClaim        string    `json:"original_claim"`
	CompetingProposals   []string  `json:"competing_proposals,omitempty"`
	KeyCounterarguments  []string  `json:"key_counterarguments,omitempty"`
	VerifiedEvidenceRefs []string  `json:"verified_evidence_refs,omitempty"`
	UnresolvedQuestions  []string  `json:"unresolved_questions,omitempty"`
	GeneratedAt          time.Time `json:"generated_at"`
}

// DiscussionThread coordinates a bounded multi-round technical debate over canonical findings/proposals.
type DiscussionThread struct {
	ID                    string              `json:"id"`
	AuditID               string              `json:"audit_id"`
	Topic                 string              `json:"topic"`
	FindingIDs            []string            `json:"finding_ids,omitempty"`
	Participants          []string            `json:"participants,omitempty"`
	Status                ThreadStatus        `json:"status"`
	CurrentRound          int                 `json:"current_round"`
	MaxRounds             int                 `json:"max_rounds"`
	StagnantTurns         int                 `json:"stagnant_turns,omitempty"`
	UnresolvedReason      string              `json:"unresolved_reason,omitempty"`
	SeenNoveltyKeys       []string            `json:"seen_novelty_keys,omitempty"`
	ZeroNoveltyRounds     int                 `json:"zero_novelty_rounds,omitempty"`
	OpenConflictIDs       []string            `json:"open_conflict_ids,omitempty"`
	WithdrawnFindingIDs   []string            `json:"withdrawn_finding_ids,omitempty"`
	StopReason            string              `json:"stop_reason,omitempty"`
	ReferencedDecisionIDs []string            `json:"referenced_decision_ids,omitempty"`
	Messages              []DiscussionMessage `json:"messages,omitempty"`
	Summary               *ThreadSummary      `json:"summary,omitempty"`
	CreatedAt             time.Time           `json:"created_at"`
	UpdatedAt             time.Time           `json:"updated_at"`
}

// CollabAttemptKind identifies the active collaboration operation for independent crash recovery (INV-7).
type CollabAttemptKind string

const (
	CollabAttemptBaseline   CollabAttemptKind = "baseline"
	CollabAttemptDiscuss    CollabAttemptKind = "discuss"
	CollabAttemptValidate   CollabAttemptKind = "validate"
	CollabAttemptTaskVerify CollabAttemptKind = "task_verify"
)

// CollabActiveAttempt tracks an in-flight collaboration operation independently of core Session.Status.
type CollabActiveAttempt struct {
	AttemptID string            `json:"attempt_id"`
	OwnerPID  int               `json:"owner_pid"`
	Kind      CollabAttemptKind `json:"kind"`
	ThreadID  string            `json:"thread_id,omitempty"`
	TaskID    string            `json:"task_id,omitempty"`
	StartedAt time.Time         `json:"started_at"`
}

// CollabAttemptRecord is an append-only execution/recovery log entry for collaboration attempts.
type CollabAttemptRecord struct {
	AttemptID   string            `json:"attempt_id"`
	Kind        CollabAttemptKind `json:"kind"`
	ThreadID    string            `json:"thread_id,omitempty"`
	TaskID      string            `json:"task_id,omitempty"`
	Status      string            `json:"status"` // completed | failed | cancelled | interrupted
	Error       string            `json:"error,omitempty"`
	StartedAt   time.Time         `json:"started_at"`
	CompletedAt time.Time         `json:"completed_at"`
}
