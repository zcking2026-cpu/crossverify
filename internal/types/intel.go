package types

import (
	"strings"
	"time"
)

// TaskType classifies the engineering task so workflow orchestration can choose
// appropriate understanding depth, discovery passes, impact checks, and roles.
type TaskType string

const (
	TaskBugFix                  TaskType = "BUG_FIX"
	TaskFeatureImplementation   TaskType = "FEATURE_IMPLEMENTATION"
	TaskFeatureExtension        TaskType = "FEATURE_EXTENSION"
	TaskRequirementAnalysis     TaskType = "REQUIREMENT_ANALYSIS"
	TaskArchitectureReview      TaskType = "ARCHITECTURE_REVIEW"
	TaskRefactoring             TaskType = "REFACTORING"
	TaskPerformanceOptimization TaskType = "PERFORMANCE_OPTIMIZATION"
	TaskCodeMaintenance         TaskType = "CODE_MAINTENANCE"
	TaskTestImprovement         TaskType = "TEST_IMPROVEMENT"
	TaskDocumentation           TaskType = "DOCUMENTATION"
	TaskTechnicalResearch       TaskType = "TECHNICAL_RESEARCH"
	TaskProductImprovement      TaskType = "PRODUCT_IMPROVEMENT"
)

// AllTaskTypes returns all 12 supported TaskType values in canonical order.
func AllTaskTypes() []TaskType {
	return []TaskType{
		TaskBugFix,
		TaskFeatureImplementation,
		TaskFeatureExtension,
		TaskRequirementAnalysis,
		TaskArchitectureReview,
		TaskRefactoring,
		TaskPerformanceOptimization,
		TaskCodeMaintenance,
		TaskTestImprovement,
		TaskDocumentation,
		TaskTechnicalResearch,
		TaskProductImprovement,
	}
}

// IsValid reports whether t is a recognized TaskType.
func (t TaskType) IsValid() bool {
	switch t {
	case TaskBugFix,
		TaskFeatureImplementation,
		TaskFeatureExtension,
		TaskRequirementAnalysis,
		TaskArchitectureReview,
		TaskRefactoring,
		TaskPerformanceOptimization,
		TaskCodeMaintenance,
		TaskTestImprovement,
		TaskDocumentation,
		TaskTechnicalResearch,
		TaskProductImprovement:
		return true
	default:
		return false
	}
}

// WorkflowDepth selects the thoroughness budget for an engineering intelligence workflow.
type WorkflowDepth string

const (
	WorkflowDepthFast     WorkflowDepth = "fast"
	WorkflowDepthStandard WorkflowDepth = "standard"
	WorkflowDepthDeep     WorkflowDepth = "deep"
)

// AllWorkflowDepths returns all supported WorkflowDepth values in canonical order.
func AllWorkflowDepths() []WorkflowDepth {
	return []WorkflowDepth{
		WorkflowDepthFast,
		WorkflowDepthStandard,
		WorkflowDepthDeep,
	}
}

// IsValid reports whether d is a recognized WorkflowDepth.
func (d WorkflowDepth) IsValid() bool {
	switch d {
	case WorkflowDepthFast, WorkflowDepthStandard, WorkflowDepthDeep:
		return true
	default:
		return false
	}
}

// CurrentWorkflowPlanVersion is the schema version of EffectiveWorkflowPlan.
const CurrentWorkflowPlanVersion = 1

// EffectiveWorkflowPlan records the resolved, deterministic advisory execution plan
// derived for a TaskType and WorkflowDepth.
type EffectiveWorkflowPlan struct {
	PlanVersion                   int           `json:"plan_version"`
	TaskType                      TaskType      `json:"task_type"`
	Depth                         WorkflowDepth `json:"depth"`
	AuditType                     AuditType     `json:"audit_type"`
	UnderstandingDepth            string        `json:"understanding_depth"` // focused | standard | deep
	ReasoningDepth                string        `json:"reasoning_depth,omitempty"`
	EnableDiscovery               bool          `json:"enable_discovery"`
	DiscoveryMode                 string        `json:"discovery_mode,omitempty"` // none | focused | lightweight | standard | deep | comprehensive
	DiscoveryPerspectives         []string      `json:"discovery_perspectives,omitempty"`
	DiscoveryMaxItems             int           `json:"discovery_max_items,omitempty"`
	EnableImpactAnalysis          bool          `json:"enable_impact_analysis"`
	ImpactMaxDepth                int           `json:"impact_max_depth,omitempty"`
	RecommendModelReasoning       bool          `json:"recommend_model_reasoning,omitempty"`
	RecommendMultiModelDiscussion bool          `json:"recommend_multi_model_discussion,omitempty"`
	RecommendedRoles              []string      `json:"recommended_roles,omitempty"`
	SuggestedMaxDebateRounds      int           `json:"suggested_max_debate_rounds"`
	UseKnowledgeGraph             bool          `json:"use_knowledge_graph"`
	EffectiveAutonomyMode         string        `json:"effective_autonomy_mode,omitempty"`
	Rationale                     string        `json:"rationale,omitempty"`
}

// EpistemicTier communicates the evidential grounding of an engineering intelligence claim or result.
type EpistemicTier string

const (
	EpistemicConfirmed         EpistemicTier = "CONFIRMED"
	EpistemicStronglySupported EpistemicTier = "STRONGLY_SUPPORTED"
	EpistemicInferred          EpistemicTier = "INFERRED"
	EpistemicSpeculative       EpistemicTier = "SPECULATIVE"
)

// AllEpistemicTiers returns all 4 supported EpistemicTier values from strongest to weakest.
func AllEpistemicTiers() []EpistemicTier {
	return []EpistemicTier{
		EpistemicConfirmed,
		EpistemicStronglySupported,
		EpistemicInferred,
		EpistemicSpeculative,
	}
}

// IsValid reports whether e is a recognized EpistemicTier.
func (e EpistemicTier) IsValid() bool {
	switch e {
	case EpistemicConfirmed, EpistemicStronglySupported, EpistemicInferred, EpistemicSpeculative:
		return true
	default:
		return false
	}
}

// GraphNodeKind identifies the semantic category of a node in ProjectKnowledgeGraph.
type GraphNodeKind string

const (
	NodeProject     GraphNodeKind = "project"
	NodeModule      GraphNodeKind = "module"
	NodeFile        GraphNodeKind = "file"
	NodeFunction    GraphNodeKind = "function"
	NodeAPI         GraphNodeKind = "api"
	NodeDataModel   GraphNodeKind = "data_model"
	NodeFeature     GraphNodeKind = "feature"
	NodeRequirement GraphNodeKind = "requirement"
	NodeFinding     GraphNodeKind = "finding"
	NodeDecision    GraphNodeKind = "decision"
	NodeTask        GraphNodeKind = "task"
	NodeTest        GraphNodeKind = "test"
	NodeDependency  GraphNodeKind = "dependency"
	NodeCommit      GraphNodeKind = "commit"
)

// AllGraphNodeKinds returns all 14 supported GraphNodeKind values in canonical order.
func AllGraphNodeKinds() []GraphNodeKind {
	return []GraphNodeKind{
		NodeProject,
		NodeModule,
		NodeFile,
		NodeFunction,
		NodeAPI,
		NodeDataModel,
		NodeFeature,
		NodeRequirement,
		NodeFinding,
		NodeDecision,
		NodeTask,
		NodeTest,
		NodeDependency,
		NodeCommit,
	}
}

// IsValid reports whether k is a recognized GraphNodeKind.
func (k GraphNodeKind) IsValid() bool {
	switch k {
	case NodeProject,
		NodeModule,
		NodeFile,
		NodeFunction,
		NodeAPI,
		NodeDataModel,
		NodeFeature,
		NodeRequirement,
		NodeFinding,
		NodeDecision,
		NodeTask,
		NodeTest,
		NodeDependency,
		NodeCommit:
		return true
	default:
		return false
	}
}

// GraphEdgeKind identifies the semantic relationship between two nodes in ProjectKnowledgeGraph.
type GraphEdgeKind string

const (
	EdgeDefines      GraphEdgeKind = "defines"
	EdgeImports      GraphEdgeKind = "imports"
	EdgeCalls        GraphEdgeKind = "calls"
	EdgeExposes      GraphEdgeKind = "exposes"
	EdgeTests        GraphEdgeKind = "tests"
	EdgeImplements   GraphEdgeKind = "implements"
	EdgeDependsOn    GraphEdgeKind = "depends_on"
	EdgeAffects      GraphEdgeKind = "affects"
	EdgeDerivedFrom  GraphEdgeKind = "derived_from"
	EdgeDocumentedBy GraphEdgeKind = "documented_by"
	EdgeDecidedFor   GraphEdgeKind = "decided_for"
	EdgeRelatesTo    GraphEdgeKind = "relates_to"
	EdgeTombstoned   GraphEdgeKind = "tombstoned"
)

// AllGraphEdgeKinds returns all 13 supported GraphEdgeKind values in canonical order.
func AllGraphEdgeKinds() []GraphEdgeKind {
	return []GraphEdgeKind{
		EdgeDefines,
		EdgeImports,
		EdgeCalls,
		EdgeExposes,
		EdgeTests,
		EdgeImplements,
		EdgeDependsOn,
		EdgeAffects,
		EdgeDerivedFrom,
		EdgeDocumentedBy,
		EdgeDecidedFor,
		EdgeRelatesTo,
		EdgeTombstoned,
	}
}

// IsValid reports whether k is a recognized GraphEdgeKind.
func (k GraphEdgeKind) IsValid() bool {
	switch k {
	case EdgeDefines,
		EdgeImports,
		EdgeCalls,
		EdgeExposes,
		EdgeTests,
		EdgeImplements,
		EdgeDependsOn,
		EdgeAffects,
		EdgeDerivedFrom,
		EdgeDocumentedBy,
		EdgeDecidedFor,
		EdgeRelatesTo,
		EdgeTombstoned:
		return true
	default:
		return false
	}
}

// KnowledgeFileState tracks per-file extraction metadata and staleness inside ProjectKnowledgeGraph.
type KnowledgeFileState struct {
	Path                  string    `json:"path"`
	Language              string    `json:"language,omitempty"`
	ExtractorKind         string    `json:"extractor_kind"` // go_ast | regex_heuristic | manifest | markdown | metadata_only
	Size                  int64     `json:"size"`
	ModTimeUnixNano       int64     `json:"mod_time_unix_nano"`
	ContentSHA256         string    `json:"content_sha256,omitempty"`
	ContentDigestVerified bool      `json:"content_digest_verified"`
	HintReused            bool      `json:"hint_reused,omitempty"`
	Stale                 bool      `json:"stale,omitempty"`
	UnreconciledAddition  bool      `json:"unreconciled_addition,omitempty"`
	ExtractorVersion      int       `json:"extractor_version,omitempty"`
	IndexedAt             time.Time `json:"indexed_at"`
}

// KnowledgeNode represents a single indexed entity in ProjectKnowledgeGraph.
type KnowledgeNode struct {
	ID          string            `json:"id"`
	Kind        GraphNodeKind     `json:"kind"`
	Name        string            `json:"name"`
	Module      string            `json:"module,omitempty"`
	Path        string            `json:"path,omitempty"`
	Line        int               `json:"line,omitempty"`
	Signature   string            `json:"signature,omitempty"`
	Exported    bool              `json:"exported,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	SourcePaths []string          `json:"source_paths,omitempty"`
	Stale       bool              `json:"stale,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// KnowledgeEdge represents a directed relationship between two KnowledgeNodes.
type KnowledgeEdge struct {
	ID          string            `json:"id"`
	Kind        GraphEdgeKind     `json:"kind"`
	FromID      string            `json:"from_id"`
	ToID        string            `json:"to_id"`
	SourcePaths []string          `json:"source_paths,omitempty"`
	Confidence  float64           `json:"confidence,omitempty"`
	Tombstoned  bool              `json:"tombstoned,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// GraphQualitySnapshot records longitudinal structural quality metrics captured at graph sync time.
type GraphQualitySnapshot struct {
	SyncedAt                      time.Time `json:"synced_at"`
	FileCount                     int       `json:"file_count"`
	OversizedFileCount            int       `json:"oversized_file_count"`
	MaxFileLines                  int       `json:"max_file_lines"`
	HighCouplingModuleCount       int       `json:"high_coupling_module_count"`
	UntestedModuleRatio           float64   `json:"untested_module_ratio"`
	SemanticEdgeDensity           float64   `json:"semantic_edge_density"`
	UnresolvedInternalImportRatio float64   `json:"unresolved_internal_import_ratio"`
}

// ArchitecturalTrendSummary summarizes longitudinal structural quality trends across graph snapshots.
type ArchitecturalTrendSummary struct {
	Status                   string  `json:"status"` // "improving" | "stable" | "degrading" | "insufficient_history"
	SnapshotsCompared        int     `json:"snapshots_compared"`
	OversizedFileDelta       int     `json:"oversized_file_delta,omitempty"`
	HighCouplingModuleDelta  int     `json:"high_coupling_module_delta,omitempty"`
	UntestedModuleRatioDelta float64 `json:"untested_module_ratio_delta,omitempty"`
	UnresolvedImportDelta    float64 `json:"unresolved_import_delta,omitempty"`
	Summary                  string  `json:"summary,omitempty"`
}

// RecurringRootCauseSummary aggregates repeated defect root causes across sessions and paths.
type RecurringRootCauseSummary struct {
	RootCause     string   `json:"root_cause"`
	Category      string   `json:"category,omitempty"`
	Occurrences   int      `json:"occurrences"`
	AffectedPaths []string `json:"affected_paths,omitempty"`
	Module        string   `json:"module,omitempty"`
}

// ProjectKnowledgeGraph stores the workspace-scoped, deny-policy-filtered structural graph.
type ProjectKnowledgeGraph struct {
	WorkspaceHash             string                        `json:"workspace_hash"`
	WorkspacePath             string                        `json:"workspace_path,omitempty"`
	Generation                int64                         `json:"generation"`
	ExtractorVersion          int                           `json:"extractor_version,omitempty"`
	DenyPolicyDigest          string                        `json:"deny_policy_digest,omitempty"`
	ResolutionManifestDigests map[string]string             `json:"resolution_manifest_digests,omitempty"`
	Complete                  bool                          `json:"complete"`
	HintOnly                  bool                          `json:"hint_only,omitempty"`
	AuthoritativeEnumeration  bool                          `json:"authoritative_enumeration"`
	SourceSnapshotDigest      string                        `json:"source_snapshot_digest,omitempty"`
	Files                     map[string]KnowledgeFileState `json:"files,omitempty"`
	Nodes                     map[string]KnowledgeNode      `json:"nodes,omitempty"`
	Edges                     []KnowledgeEdge               `json:"edges,omitempty"`
	QualityHistory            []GraphQualitySnapshot        `json:"quality_history,omitempty"`
	PurgedDeniedCount         int                           `json:"purged_denied_count,omitempty"`
	Warnings                  []string                      `json:"warnings,omitempty"`
	SyncedAt                  time.Time                     `json:"synced_at"`
}

// KnowledgeGraphSummary provides compact counts and freshness metadata for a ProjectKnowledgeGraph.
type KnowledgeGraphSummary struct {
	WorkspaceHash            string    `json:"workspace_hash"`
	Generation               int64     `json:"generation"`
	DenyPolicyDigest         string    `json:"deny_policy_digest,omitempty"`
	Complete                 bool      `json:"complete"`
	HintOnly                 bool      `json:"hint_only,omitempty"`
	AuthoritativeEnumeration bool      `json:"authoritative_enumeration"`
	FileCount                int       `json:"file_count"`
	NodeCount                int       `json:"node_count"`
	EdgeCount                int       `json:"edge_count"`
	StaleNodeCount           int       `json:"stale_node_count"`
	PurgedDeniedCount        int       `json:"purged_denied_count,omitempty"`
	SyncedAt                 time.Time `json:"synced_at"`
}

// CrossSessionRef links a workspace scope to a historical decision, finding, or improvement task
// recorded in an earlier audit session without exposing denied paths.
type CrossSessionRef struct {
	Kind               string    `json:"kind"` // decision | finding | task
	SourceAuditID      string    `json:"source_audit_id"`
	CanonicalID        string    `json:"canonical_id"`
	RecordDigest       string    `json:"record_digest,omitempty"`
	DigestKind         string    `json:"digest_kind,omitempty"` // stored_record_digest | projection_reference_digest
	ProjectionBasis    string    `json:"projection_basis,omitempty"`
	StatusOrOutcome    string    `json:"status_or_outcome,omitempty"`
	Severity           string    `json:"severity,omitempty"`
	SafePaths          []string  `json:"safe_paths,omitempty"`
	Stale              bool      `json:"stale,omitempty"`
	StaleReason        string    `json:"stale_reason,omitempty"`
	SupersededBy       string    `json:"superseded_by,omitempty"`
	SnapshotFormat     string    `json:"snapshot_format,omitempty"`
	SnapshotComparison string    `json:"snapshot_comparison,omitempty"` // fresh | drifted | commit_provenance_only | unknown
	ContractComparison string    `json:"contract_comparison,omitempty"` // unchanged | changed | unknown
	ContractChanged    bool      `json:"contract_changed,omitempty"`
	ExecutionOutcome   string    `json:"execution_outcome,omitempty"` // PROMOTED | ROLLED_BACK | ROLLBACK_CONFLICT | FAILED | PAUSED
	RollbackCount      int       `json:"rollback_count,omitempty"`
	LastAttemptID      string    `json:"last_attempt_id,omitempty"`
	RootCause          string    `json:"root_cause,omitempty"`
	FindingCategory    string    `json:"finding_category,omitempty"`
	LastFailureSummary string    `json:"last_failure_summary,omitempty"`
	RecordedAt         time.Time `json:"recorded_at"`
}

// RejectionMemoryEntry is an in-memory orchestrator projection of a digest-verified rejection
// decision used by discovery and continuous improvement to suppress unchanged re-recommendations
// and automatically reconsider when governed files or contracts change (never persisted as
// unverified free text in Knowledge Graph per INV-10).
type RejectionMemoryEntry struct {
	DecisionID                 string            `json:"decision_id"`
	SourceAuditID              string            `json:"source_audit_id"`
	Outcome                    string            `json:"outcome"`
	RejectedAlternatives       []string          `json:"rejected_alternatives,omitempty"`
	RejectedAlternativeReasons map[string]string `json:"rejected_alternative_reasons,omitempty"`
	SafePaths                  []string          `json:"safe_paths,omitempty"`
	FreshnessVerified          bool              `json:"freshness_verified"`
	Stale                      bool              `json:"stale,omitempty"`
	StaleReason                string            `json:"stale_reason,omitempty"`
	ContractChanged            bool              `json:"contract_changed,omitempty"`
	RequirementsChanged        bool              `json:"requirements_changed,omitempty"`
	SupersededBy               string            `json:"superseded_by,omitempty"`
}

// SuppressedRecommendation explains why a candidate recommendation was suppressed by a verified
// unchanged historical rejection decision.
type SuppressedRecommendation struct {
	OpportunityID          string `json:"opportunity_id"`
	Title                  string `json:"title"`
	SuppressedByDecisionID string `json:"suppressed_by_decision_id"`
	Reason                 string `json:"reason"`
	RejectedAlternative    string `json:"rejected_alternative,omitempty"`
	RejectionReason        string `json:"rejection_reason,omitempty"`
	AcceptanceReason       string `json:"acceptance_reason,omitempty"`
}

// AcceptedMemoryEntry is an in-memory orchestrator projection of a digest-verified acceptance
// decision and its downstream task status/regression feedback (INV-10, INV-11).
type AcceptedMemoryEntry struct {
	DecisionID              string   `json:"decision_id"`
	Outcome                 string   `json:"outcome,omitempty"`
	SafePaths               []string `json:"safe_paths,omitempty"`
	AcceptedRecommendations []string `json:"accepted_recommendations,omitempty"`
	Rationale               string   `json:"rationale,omitempty"`
	AcceptanceReason        string   `json:"acceptance_reason,omitempty"`
	TaskIDs                 []string `json:"task_ids,omitempty"`
	LatestTaskStatus        string   `json:"latest_task_status,omitempty"`
	Reverted                bool     `json:"reverted,omitempty"`
	RevertedReason          string   `json:"reverted_reason,omitempty"`
	Stale                   bool     `json:"stale,omitempty"`
	StaleReason             string   `json:"stale_reason,omitempty"`
	ContractChanged         bool     `json:"contract_changed,omitempty"`
	RequirementsChanged     bool     `json:"requirements_changed,omitempty"`
	SupersededBy            string   `json:"superseded_by,omitempty"`
	FreshnessVerified       bool     `json:"freshness_verified"`
}

// HistoricalTradeoffSummary captures a compact, digest-verified summary of past accepted and
// rejected trade-offs along with staleness and drift status.
type HistoricalTradeoffSummary struct {
	DecisionID              string            `json:"decision_id"`
	Outcome                 string            `json:"outcome"`
	Rationale               string            `json:"rationale,omitempty"`
	SafePaths               []string          `json:"safe_paths,omitempty"`
	AcceptedRecommendations []string          `json:"accepted_recommendations,omitempty"`
	AcceptanceReasons       map[string]string `json:"acceptance_reasons,omitempty"`
	RejectedAlternatives    []string          `json:"rejected_alternatives,omitempty"`
	RejectionReasons        map[string]string `json:"rejection_reasons,omitempty"`
	Stale                   bool              `json:"stale,omitempty"`
	StaleReason             string            `json:"stale_reason,omitempty"`
	ContractChanged         bool              `json:"contract_changed,omitempty"`
	RequirementsChanged     bool              `json:"requirements_changed,omitempty"`
}

// KnowledgeQualityReport surfaces structural quality, staleness, defect recurrence, rollback
// history, and contract-drift health of the workspace Knowledge Graph.
type KnowledgeQualityReport struct {
	ExtractorDistribution             map[string]int              `json:"extractor_distribution,omitempty"`
	SemanticEdgeCount                 int                         `json:"semantic_edge_count"`
	SemanticEdgeDensity               float64                     `json:"semantic_edge_density"`
	UnresolvedInternalImportRatio     float64                     `json:"unresolved_internal_import_ratio"`
	TotalDecisions                    int                         `json:"total_decisions"`
	StaleDecisionCount                int                         `json:"stale_decision_count"`
	UnknownFreshnessDecisionCount     int                         `json:"unknown_freshness_decision_count"`
	SupersededDecisionCount           int                         `json:"superseded_decision_count"`
	RepeatedDefectClusterCount        int                         `json:"repeated_defect_cluster_count"`
	RolledBackTaskCount               int                         `json:"rolled_back_task_count"`
	RollbackConflictCount             int                         `json:"rollback_conflict_count"`
	RegressedTaskCount                int                         `json:"regressed_task_count,omitempty"`
	RequirementsDriftedDecisionCount  int                         `json:"requirements_drifted_decision_count,omitempty"`
	ContractDriftWarnings             []string                    `json:"contract_drift_warnings,omitempty"`
	RequirementDriftWarnings          []string                    `json:"requirement_drift_warnings,omitempty"`
	DefectHotspotModules              []string                    `json:"defect_hotspot_modules,omitempty"`
	HistoricalTradeoffs               []HistoricalTradeoffSummary `json:"historical_tradeoffs,omitempty"`
	RecurringRootCauses               []RecurringRootCauseSummary `json:"recurring_root_causes,omitempty"`
	ArchitecturalTrend                *ArchitecturalTrendSummary  `json:"architectural_trend,omitempty"`
	RepeatedRollbackTaskCount         int                         `json:"repeated_rollback_task_count,omitempty"`
	RollbackHotspotModules            []string                    `json:"rollback_hotspot_modules,omitempty"`
	BaselineDriftCount                int                         `json:"baseline_drift_count,omitempty"`
	UnimplementedBaselineRequirements []string                    `json:"unimplemented_baseline_requirements,omitempty"`
}

// DeepImproveStageStatus records the execution status of one stage in Deep Improvement Mode.
type DeepImproveStageStatus struct {
	Stage         string `json:"stage"`  // "primary_analysis" | "peer_analysis" | "cross_model_discussion" | "primary_adjudication"
	Status        string `json:"status"` // "executed" | "skipped_budget" | "skipped_cap" | "skipped_no_peer" | "skipped_no_novelty" | "failed"
	ModelAlias    string `json:"model_alias,omitempty"`
	ModelFamily   string `json:"model_family,omitempty"`
	Reason        string `json:"reason,omitempty"`
	ItemsProduced int    `json:"items_produced,omitempty"`
}

// ModelDisagreement records a structured cross-model disagreement or challenge between primary and peer models.
type ModelDisagreement struct {
	ID              string   `json:"id"`
	Topic           string   `json:"topic"`
	TargetID        string   `json:"target_id,omitempty"`
	Stance          string   `json:"stance"` // "CORROBORATE" | "CHALLENGE" | "REFINE"
	PrimaryModel    string   `json:"primary_model,omitempty"`
	PeerModel       string   `json:"peer_model,omitempty"`
	PrimaryPosition string   `json:"primary_position"`
	PeerPosition    string   `json:"peer_position"`
	EvidenceRefs    []string `json:"evidence_refs,omitempty"`
	Resolution      string   `json:"resolution,omitempty"`
}

// ProposalAdjudication records the primary model's evidence-verified adjudication of a candidate proposal.
type ProposalAdjudication struct {
	ProposalID             string               `json:"proposal_id"`
	Title                  string               `json:"title,omitempty"`
	ProposedBy             string               `json:"proposed_by,omitempty"`
	Disposition            string               `json:"disposition"` // "accepted" | "refined" | "rejected" | "deferred"
	Rationale              string               `json:"rationale"`
	EvidenceVerified       bool                 `json:"evidence_verified"`
	EvidenceRefs           []string             `json:"evidence_refs,omitempty"`
	ResolvedDisagreementID string               `json:"resolved_disagreement_id,omitempty"`
	Bucket                 RecommendationBucket `json:"recommendation_bucket,omitempty"`
	ActionTier             DiscoveryActionTier  `json:"action_tier,omitempty"`
}

// ImprovementItem describes one prioritized, strictly advisory continuous-improvement finding.
type ImprovementItem struct {
	ID                        string               `json:"id"`
	Category                  string               `json:"category"` // repeated_defect | regressed_or_rolled_back_task | unfinished_task | architectural_degradation | missing_tests | stale_decision | simplification | recent_change_gap
	Title                     string               `json:"title"`
	ActionTier                DiscoveryActionTier  `json:"action_tier"`
	Bucket                    RecommendationBucket `json:"recommendation_bucket,omitempty"`
	SourceKind                string               `json:"source_kind,omitempty"`
	EpistemicTier             EpistemicTier        `json:"epistemic_tier"`
	Summary                   string               `json:"summary"`
	Problem                   string               `json:"problem,omitempty"`
	ImpactScope               string               `json:"impact_scope,omitempty"`
	WhyWorthHandling          string               `json:"why_worth_handling,omitempty"`
	EvidenceRefs              []string             `json:"evidence_refs,omitempty"`
	RecommendedAction         string               `json:"recommended_action,omitempty"`
	Alternatives              []string             `json:"alternatives,omitempty"`
	UserValue                 int                  `json:"user_value,omitempty"`
	EngineeringImpact         int                  `json:"engineering_impact,omitempty"`
	ImplementationCost        int                  `json:"implementation_cost,omitempty"`
	TechnicalRisk             int                  `json:"technical_risk,omitempty"`
	DependencyImpact          int                  `json:"dependency_impact,omitempty"`
	Confidence                float64              `json:"confidence,omitempty"`
	FunctionalImpact          int                  `json:"functional_impact,omitempty"`
	MaintenanceCost           int                  `json:"maintenance_cost,omitempty"`
	ExistingCapabilityOverlap string               `json:"existing_capability_overlap,omitempty"` // "none" | "partial" | "duplicate"
	OverlappingCapabilityRefs []string             `json:"overlapping_capability_refs,omitempty"`
	TimingUrgency             string               `json:"timing_urgency,omitempty"` // "now" | "next_milestone" | "defer_until_needed"
	UrgencyRationale          string               `json:"urgency_rationale,omitempty"`
	SimplerAlternative        string               `json:"simpler_alternative,omitempty"`
	JudgmentFlags             []string             `json:"judgment_flags,omitempty"`
	Disposition               string               `json:"disposition,omitempty"` // "recommended" | "deferred" | "rejected"
	DispositionReason         string               `json:"disposition_reason,omitempty"`
	EstimatedCost             string               `json:"estimated_cost,omitempty"`
	PotentialSideEffects      []string             `json:"potential_side_effects,omitempty"`
	VerificationMethod        string               `json:"verification_method,omitempty"`
	RelatedIDs                []string             `json:"related_ids,omitempty"`
	PriorityScore             float64              `json:"priority_score"`
	ReconsiderationJustified  bool                 `json:"reconsideration_justified,omitempty"`
	ReconsiderationReason     string               `json:"reconsideration_reason,omitempty"`
}

// SuggestedImprovementTask is an optional, developer-controlled task DAG candidate produced by
// continuous improvement analysis for explicit creation via verify_tasks(action="create").
type SuggestedImprovementTask struct {
	Title                 string               `json:"title"`
	Description           string               `json:"description"`
	AffectedFiles         []string             `json:"affected_files,omitempty"`
	FindingIDs            []string             `json:"finding_ids,omitempty"`
	DecisionID            string               `json:"decision_id,omitempty"`
	PriorityScore         float64              `json:"priority_score"`
	ActionTier            DiscoveryActionTier  `json:"action_tier"`
	Bucket                RecommendationBucket `json:"recommendation_bucket,omitempty"`
	VerificationMethod    string               `json:"verification_method,omitempty"`
	DependsOnSuggestedIDs []string             `json:"depends_on_suggested_ids,omitempty"`
}

// ImprovementReport is returned by verify_project(action="improve") and CLI `crossverify project improve`.
// It is strictly read-only and advisory (INV-1) and never modifies workspace files automatically.
type ImprovementReport struct {
	WorkspaceHash              string                        `json:"workspace_hash"`
	ReadOnly                   bool                          `json:"read_only"`
	AdvisoryOnly               bool                          `json:"advisory_only"`
	Items                      []ImprovementItem             `json:"items,omitempty"`
	RankingSummary             *DiscoveryRankingSummary      `json:"ranking_summary,omitempty"`
	FilteredOpportunities      []FilteredOpportunityDecision `json:"filtered_opportunities,omitempty"`
	DeepModeExecuted           bool                          `json:"deep_mode_executed,omitempty"`
	DeepModeStages             []DeepImproveStageStatus      `json:"deep_mode_stages,omitempty"`
	ModelDisagreements         []ModelDisagreement           `json:"model_disagreements,omitempty"`
	PrimaryAdjudications       []ProposalAdjudication        `json:"primary_adjudications,omitempty"`
	SuppressedRecommendations  []SuppressedRecommendation    `json:"suppressed_recommendations,omitempty"`
	SuggestedTasks             []SuggestedImprovementTask    `json:"suggested_tasks,omitempty"`
	KnowledgeQuality           KnowledgeQualityReport        `json:"knowledge_quality"`
	ReasoningStatus            ReasoningExecutionStatus      `json:"reasoning_status,omitempty"`
	ReasoningStatusLabel       string                        `json:"reasoning_status_label,omitempty"`
	ReasoningStatusExplanation string                        `json:"reasoning_status_explanation,omitempty"`
	DeeperReasoningHint        string                        `json:"deeper_reasoning_hint,omitempty"`
	Warnings                   []string                      `json:"warnings,omitempty"`
	GeneratedAt                time.Time                     `json:"generated_at"`
}

// GraphQueryKind identifies one of the 7 structured queries supported by ProjectKnowledgeGraph.
type GraphQueryKind string

const (
	QueryModulesForFeature         GraphQueryKind = "modules_for_feature"
	QueryFeaturesDependingOnModule GraphQueryKind = "features_depending_on_module"
	QueryBlastRadius               GraphQueryKind = "blast_radius"
	QueryDecisionsForScope         GraphQueryKind = "decisions_for_scope"
	QueryPriorFindingsForScope     GraphQueryKind = "prior_findings_for_scope"
	QueryTestsCoveringScope        GraphQueryKind = "tests_covering_scope"
	QueryOpenTasksForScope         GraphQueryKind = "open_tasks_for_scope"
)

// AllGraphQueryKinds returns all 7 supported GraphQueryKind values in canonical order.
func AllGraphQueryKinds() []GraphQueryKind {
	return []GraphQueryKind{
		QueryModulesForFeature,
		QueryFeaturesDependingOnModule,
		QueryBlastRadius,
		QueryDecisionsForScope,
		QueryPriorFindingsForScope,
		QueryTestsCoveringScope,
		QueryOpenTasksForScope,
	}
}

// IsValid reports whether k is a recognized GraphQueryKind.
func (k GraphQueryKind) IsValid() bool {
	switch k {
	case QueryModulesForFeature,
		QueryFeaturesDependingOnModule,
		QueryBlastRadius,
		QueryDecisionsForScope,
		QueryPriorFindingsForScope,
		QueryTestsCoveringScope,
		QueryOpenTasksForScope:
		return true
	default:
		return false
	}
}

// GraphQueryResult returns matched nodes, edges, cross-session references, and freshness diagnostics.
type GraphQueryResult struct {
	Kind             GraphQueryKind    `json:"kind"`
	Target           string            `json:"target,omitempty"`
	TargetPaths      []string          `json:"target_paths,omitempty"`
	Nodes            []KnowledgeNode   `json:"nodes,omitempty"`
	Edges            []KnowledgeEdge   `json:"edges,omitempty"`
	CrossSessionRefs []CrossSessionRef `json:"cross_session_refs,omitempty"`
	ClosureVerified  bool              `json:"closure_verified"`
	InventoryDrifted bool              `json:"inventory_drifted"`
	StalePaths       []string          `json:"stale_paths,omitempty"`
	EpistemicTier    EpistemicTier     `json:"epistemic_tier"`
	Warnings         []string          `json:"warnings,omitempty"`
}

// UnderstandingClaim records a single grounded, inferred, or assumed statement about the project.
type UnderstandingClaim struct {
	ID            string        `json:"id"`
	Statement     string        `json:"statement"`
	EpistemicTier EpistemicTier `json:"epistemic_tier"`
	SourceKind    string        `json:"source_kind"` // ast_code | test_code | manifest | documentation | heuristic | model
	EvidenceRefs  []string      `json:"evidence_refs,omitempty"`
	Stale         bool          `json:"stale,omitempty"`
}

// ModuleSummary summarizes structural and testing inventory for one module/package.
type ModuleSummary struct {
	Module          string   `json:"module"`
	Language        string   `json:"language,omitempty"`
	FileCount       int      `json:"file_count"`
	TestFileCount   int      `json:"test_file_count"`
	ExportedSymbols int      `json:"exported_symbols"`
	Imports         []string `json:"imports,omitempty"`
	SourcePaths     []string `json:"source_paths,omitempty"`
	Owners          []string `json:"owners,omitempty"`
	Responsibility  string   `json:"responsibility,omitempty"`
	Stale           bool     `json:"stale,omitempty"`
}

// BusinessWorkflowGapKind classifies a structural or behavioral gap discovered in business workflows.
type BusinessWorkflowGapKind string

const (
	WorkflowGapMissingStateTransition    BusinessWorkflowGapKind = "missing_state_transition"
	WorkflowGapIncompleteFailureHandling BusinessWorkflowGapKind = "incomplete_failure_handling"
	WorkflowGapInconsistentBusinessRule  BusinessWorkflowGapKind = "inconsistent_business_rule"
	WorkflowGapMissingIdempotency        BusinessWorkflowGapKind = "missing_idempotency"
	WorkflowGapPartialTransactionFailure BusinessWorkflowGapKind = "partial_transaction_failure"
	WorkflowGapRetryRecoveryGap          BusinessWorkflowGapKind = "retry_recovery_gap"
	WorkflowGapOperationRaceCondition    BusinessWorkflowGapKind = "operation_race_condition"
)

// AllBusinessWorkflowGapKinds returns all 7 supported BusinessWorkflowGapKind values in canonical order.
func AllBusinessWorkflowGapKinds() []BusinessWorkflowGapKind {
	return []BusinessWorkflowGapKind{
		WorkflowGapMissingStateTransition,
		WorkflowGapIncompleteFailureHandling,
		WorkflowGapInconsistentBusinessRule,
		WorkflowGapMissingIdempotency,
		WorkflowGapPartialTransactionFailure,
		WorkflowGapRetryRecoveryGap,
		WorkflowGapOperationRaceCondition,
	}
}

// IsValid reports whether k is a recognized BusinessWorkflowGapKind.
func (k BusinessWorkflowGapKind) IsValid() bool {
	switch k {
	case WorkflowGapMissingStateTransition,
		WorkflowGapIncompleteFailureHandling,
		WorkflowGapInconsistentBusinessRule,
		WorkflowGapMissingIdempotency,
		WorkflowGapPartialTransactionFailure,
		WorkflowGapRetryRecoveryGap,
		WorkflowGapOperationRaceCondition:
		return true
	default:
		return false
	}
}

// BusinessEntitySummary captures a domain entity's lifecycle fields, states, and evidence.
type BusinessEntitySummary struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Module        string        `json:"module,omitempty"`
	Path          string        `json:"path,omitempty"`
	Fields        []string      `json:"fields,omitempty"`
	StatusFields  []string      `json:"status_fields,omitempty"`
	States        []string      `json:"states,omitempty"`
	LifecycleOps  []string      `json:"lifecycle_ops,omitempty"`
	EvidenceRefs  []string      `json:"evidence_refs,omitempty"`
	EpistemicTier EpistemicTier `json:"epistemic_tier"`
}

// BusinessStateTransition describes one observed or inferred entity state transition.
type BusinessStateTransition struct {
	Entity        string        `json:"entity"`
	FromState     string        `json:"from_state,omitempty"`
	ToState       string        `json:"to_state"`
	TriggerSymbol string        `json:"trigger_symbol,omitempty"`
	GuardSummary  string        `json:"guard_summary,omitempty"`
	EvidenceRef   string        `json:"evidence_ref,omitempty"`
	EpistemicTier EpistemicTier `json:"epistemic_tier"`
}

// BusinessWorkflowStep represents one ordered step in a traced business workflow.
type BusinessWorkflowStep struct {
	Symbol        string        `json:"symbol"`
	Module        string        `json:"module,omitempty"`
	Kind          string        `json:"kind"` // api_entry | validation | business_logic | state_write | external_call | compensation | persistence
	EvidenceRef   string        `json:"evidence_ref,omitempty"`
	EpistemicTier EpistemicTier `json:"epistemic_tier,omitempty"`
	BoundaryKind  string        `json:"boundary_kind,omitempty"` // "" | cross_module | cross_language | external_service | async | dynamic
	Uncertainties []string      `json:"uncertainties,omitempty"`
}

// BusinessWorkflow summarizes an end-to-end domain workflow, state transitions, and test coverage.
type BusinessWorkflow struct {
	ID                        string                    `json:"id"`
	Name                      string                    `json:"name"`
	Entrypoint                string                    `json:"entrypoint,omitempty"`
	Entities                  []string                  `json:"entities,omitempty"`
	Steps                     []BusinessWorkflowStep    `json:"steps,omitempty"`
	CrossModulePath           []string                  `json:"cross_module_path,omitempty"`
	StateTransitions          []BusinessStateTransition `json:"state_transitions,omitempty"`
	ErrorAndCompensationPaths []string                  `json:"error_and_compensation_paths,omitempty"`
	RelevantTests             []string                  `json:"relevant_tests,omitempty"`
	EpistemicTier             EpistemicTier             `json:"epistemic_tier"`
	Stale                     bool                      `json:"stale,omitempty"`
	Uncertainties             []string                  `json:"uncertainties,omitempty"`
	BoundaryCrossings         []string                  `json:"boundary_crossings,omitempty"`
	ChainTruncated            bool                      `json:"chain_truncated,omitempty"`
}

// BusinessWorkflowGap flags a detected gap or risk across extracted business workflows.
type BusinessWorkflowGap struct {
	ID                string                  `json:"id"`
	Kind              BusinessWorkflowGapKind `json:"kind"`
	WorkflowID        string                  `json:"workflow_id,omitempty"`
	Entity            string                  `json:"entity,omitempty"`
	Title             string                  `json:"title"`
	Severity          string                  `json:"severity"` // high | medium | low
	EpistemicTier     EpistemicTier           `json:"epistemic_tier"`
	EvidenceRefs      []string                `json:"evidence_refs,omitempty"`
	RecommendedFix    string                  `json:"recommended_fix,omitempty"`
	Uncertainties     []string                `json:"uncertainties,omitempty"`
	BoundaryCrossings []string                `json:"boundary_crossings,omitempty"`
}

// WorkflowScanCoverage transparently reports file scanning, exclusion counts, parse failures,
// unresolved/dynamic/async/external boundaries, and detector abstention reasons.
type WorkflowScanCoverage struct {
	TotalCandidateFiles            int               `json:"total_candidate_files"`
	ScannedFileCount               int               `json:"scanned_file_count"`
	ScannedByLanguage              map[string]int    `json:"scanned_by_language,omitempty"`
	UnsupportedLanguageFileCount   int               `json:"unsupported_language_file_count"`
	SkippedTestOrGeneratedCount    int               `json:"skipped_test_or_generated_count"`
	SkippedByBudgetCount           int               `json:"skipped_by_budget_count"`
	SkippedBySizeCount             int               `json:"skipped_by_size_count"`
	SkippedByDenyCount             int               `json:"skipped_by_deny_count"` // observed exclusions; lower bound when DeniedSubtreePruned is true
	DeniedSubtreePruned            bool              `json:"denied_subtree_pruned,omitempty"`
	SkippedUnreadableCount         int               `json:"skipped_unreadable_count"`
	StaleFileCount                 int               `json:"stale_file_count"`
	ParseFailuresTotal             int               `json:"parse_failures_total"`
	ParseFailuresByLanguage        map[string]int    `json:"parse_failures_by_language,omitempty"`
	UnresolvedCallSiteCount        int               `json:"unresolved_call_site_count"`
	InterfaceCallCount             int               `json:"interface_call_count"`
	DynamicCallCount               int               `json:"dynamic_call_count"`
	AsyncBoundaryCount             int               `json:"async_boundary_count"`
	ExternalServiceCallCount       int               `json:"external_service_call_count"`
	TruncatedChainCount            int               `json:"truncated_chain_count"`
	OutputTruncated                bool              `json:"output_truncated,omitempty"`
	AbstainedByDetector            map[string]string `json:"abstained_by_detector,omitempty"`
	SchemaOrInfraFileCount         int               `json:"schema_or_infra_file_count,omitempty"`
	SchemaOrInfraPaths             []string          `json:"schema_or_infra_paths,omitempty"`
	HasUninspectedSchemaOrInfra    bool              `json:"has_uninspected_schema_or_infra,omitempty"`
	SchemaOrInfraMayAffectWorkflow bool              `json:"schema_or_infra_may_affect_workflow,omitempty"`
	FocusInvalidOrEmpty            bool              `json:"focus_invalid_or_empty,omitempty"`
}

// BusinessWorkflowMap aggregates extracted entities, transitions, workflows, and workflow gaps.
type BusinessWorkflowMap struct {
	Entities           []BusinessEntitySummary   `json:"entities,omitempty"`
	StateTransitions   []BusinessStateTransition `json:"state_transitions,omitempty"`
	Workflows          []BusinessWorkflow        `json:"workflows,omitempty"`
	Gaps               []BusinessWorkflowGap     `json:"gaps,omitempty"`
	CoverageIncomplete bool                      `json:"coverage_incomplete,omitempty"`
	ScannedFileCount   int                       `json:"scanned_file_count,omitempty"`
	ScanCoverage       *WorkflowScanCoverage     `json:"scan_coverage,omitempty"`
	AbstainedDetectors []string                  `json:"abstained_detectors,omitempty"`
	Warnings           []string                  `json:"warnings,omitempty"`
}

// TestingProfile summarizes observed test coverage structure across modules.
type TestingProfile struct {
	TotalTestFiles     int           `json:"total_test_files"`
	TotalTestFunctions int           `json:"total_test_functions"`
	TestedModules      []string      `json:"tested_modules,omitempty"`
	UntestedModules    []string      `json:"untested_modules,omitempty"`
	EpistemicTier      EpistemicTier `json:"epistemic_tier"`
}

// LanguageCapabilityProfile honestly reports the semantic extraction tier,
// confidence ceiling, supported relations, and known limitations per language.
type LanguageCapabilityProfile struct {
	Language          string   `json:"language"`
	ExtractorKind     string   `json:"extractor_kind"`
	FileCount         int      `json:"file_count"`
	ConfidenceCeiling float64  `json:"confidence_ceiling"`
	Capabilities      []string `json:"capabilities,omitempty"`
	Limitations       []string `json:"limitations,omitempty"`
}

// ProjectUnderstanding is a structured, epistemically stratified synthesis of a workspace.
type ProjectUnderstanding struct {
	WorkspaceHash          string                      `json:"workspace_hash"`
	PurposeSummary         string                      `json:"purpose_summary,omitempty"`
	ConfirmedFacts         []UnderstandingClaim        `json:"confirmed_facts,omitempty"`
	DocumentedRequirements []UnderstandingClaim        `json:"documented_requirements,omitempty"`
	InferredRequirements   []UnderstandingClaim        `json:"inferred_requirements,omitempty"`
	UnverifiedAssumptions  []UnderstandingClaim        `json:"unverified_assumptions,omitempty"`
	KnownGaps              []UnderstandingClaim        `json:"known_gaps,omitempty"`
	Modules                []ModuleSummary             `json:"modules,omitempty"`
	Entrypoints            []string                    `json:"entrypoints,omitempty"`
	APIs                   []KnowledgeNode             `json:"apis,omitempty"`
	DataModels             []KnowledgeNode             `json:"data_models,omitempty"`
	BusinessWorkflows      *BusinessWorkflowMap        `json:"business_workflows,omitempty"`
	TestingProfile         TestingProfile              `json:"testing_profile"`
	LanguageCapabilities   []LanguageCapabilityProfile `json:"language_capabilities,omitempty"`
	HistoricalDecisions    []CrossSessionRef           `json:"historical_decisions,omitempty"`
	ClosureVerified        bool                        `json:"closure_verified"`
	InventoryDrifted       bool                        `json:"inventory_drifted"`
	StalePaths             []string                    `json:"stale_paths,omitempty"`
	Warnings               []string                    `json:"warnings,omitempty"`
	GeneratedAt            time.Time                   `json:"generated_at"`
}

// DiscoveryPerspective classifies the engineering or product lens of a DiscoveryOpportunity.
type DiscoveryPerspective string

const (
	PerspectiveFunctionalCompleteness DiscoveryPerspective = "functional_completeness"
	PerspectiveUserExperience         DiscoveryPerspective = "user_experience"
	PerspectiveProductOpportunities   DiscoveryPerspective = "product_opportunities"
	PerspectiveArchitecture           DiscoveryPerspective = "architecture"
	PerspectiveCodeQuality            DiscoveryPerspective = "code_quality"
	PerspectiveReliability            DiscoveryPerspective = "reliability"
	PerspectivePerformance            DiscoveryPerspective = "performance"
	PerspectiveExtensibility          DiscoveryPerspective = "extensibility"
	PerspectiveMaintainability        DiscoveryPerspective = "maintainability"
	PerspectiveCompatibility          DiscoveryPerspective = "compatibility"
)

// AllDiscoveryPerspectives returns all 10 supported DiscoveryPerspective values in canonical order.
func AllDiscoveryPerspectives() []DiscoveryPerspective {
	return []DiscoveryPerspective{
		PerspectiveFunctionalCompleteness,
		PerspectiveUserExperience,
		PerspectiveProductOpportunities,
		PerspectiveArchitecture,
		PerspectiveCodeQuality,
		PerspectiveReliability,
		PerspectivePerformance,
		PerspectiveExtensibility,
		PerspectiveMaintainability,
		PerspectiveCompatibility,
	}
}

// IsValid reports whether p is a recognized DiscoveryPerspective.
func (p DiscoveryPerspective) IsValid() bool {
	switch p {
	case PerspectiveFunctionalCompleteness,
		PerspectiveUserExperience,
		PerspectiveProductOpportunities,
		PerspectiveArchitecture,
		PerspectiveCodeQuality,
		PerspectiveReliability,
		PerspectivePerformance,
		PerspectiveExtensibility,
		PerspectiveMaintainability,
		PerspectiveCompatibility:
		return true
	default:
		return false
	}
}

// EvolutionRiskCategory classifies long-term architectural and evolutionary risks.
type EvolutionRiskCategory string

const (
	RiskScalability              EvolutionRiskCategory = "scalability"
	RiskExtensibility            EvolutionRiskCategory = "extensibility"
	RiskDependencyGrowth         EvolutionRiskCategory = "dependency_growth"
	RiskAPIEvolution             EvolutionRiskCategory = "api_evolution"
	RiskDataMigration            EvolutionRiskCategory = "data_migration"
	RiskPerformanceBottlenecks   EvolutionRiskCategory = "performance_bottlenecks"
	RiskConcurrency              EvolutionRiskCategory = "concurrency"
	RiskMaintainability          EvolutionRiskCategory = "maintainability"
	RiskCompatibility            EvolutionRiskCategory = "compatibility"
	RiskFailureRecovery          EvolutionRiskCategory = "failure_recovery"
	RiskArchitecturalConstraints EvolutionRiskCategory = "architectural_constraints"
)

// AllEvolutionRiskCategories returns all 11 supported EvolutionRiskCategory values in canonical order.
func AllEvolutionRiskCategories() []EvolutionRiskCategory {
	return []EvolutionRiskCategory{
		RiskScalability,
		RiskExtensibility,
		RiskDependencyGrowth,
		RiskAPIEvolution,
		RiskDataMigration,
		RiskPerformanceBottlenecks,
		RiskConcurrency,
		RiskMaintainability,
		RiskCompatibility,
		RiskFailureRecovery,
		RiskArchitecturalConstraints,
	}
}

// IsValid reports whether c is a recognized EvolutionRiskCategory.
func (c EvolutionRiskCategory) IsValid() bool {
	switch c {
	case RiskScalability,
		RiskExtensibility,
		RiskDependencyGrowth,
		RiskAPIEvolution,
		RiskDataMigration,
		RiskPerformanceBottlenecks,
		RiskConcurrency,
		RiskMaintainability,
		RiskCompatibility,
		RiskFailureRecovery,
		RiskArchitecturalConstraints:
		return true
	default:
		return false
	}
}

// DiscoveryClassification separates discovery outputs into clear actionable buckets.
type DiscoveryClassification string

const (
	DiscoveryRequiredOmission             DiscoveryClassification = "required_omission"
	DiscoveryConfirmedDefect              DiscoveryClassification = "confirmed_defect"
	DiscoveryStronglySupportedOpportunity DiscoveryClassification = "strongly_supported_opportunity"
	DiscoveryInferredOpportunity          DiscoveryClassification = "inferred_opportunity"
	DiscoverySpeculativeFutureIdea        DiscoveryClassification = "speculative_future_idea"
)

// AllDiscoveryClassifications returns all 5 supported DiscoveryClassification values.
func AllDiscoveryClassifications() []DiscoveryClassification {
	return []DiscoveryClassification{
		DiscoveryRequiredOmission,
		DiscoveryConfirmedDefect,
		DiscoveryStronglySupportedOpportunity,
		DiscoveryInferredOpportunity,
		DiscoverySpeculativeFutureIdea,
	}
}

// IsValid reports whether c is a recognized DiscoveryClassification.
func (c DiscoveryClassification) IsValid() bool {
	switch c {
	case DiscoveryRequiredOmission,
		DiscoveryConfirmedDefect,
		DiscoveryStronglySupportedOpportunity,
		DiscoveryInferredOpportunity,
		DiscoverySpeculativeFutureIdea:
		return true
	default:
		return false
	}
}

// DiscoveryActionTier separates discovery outputs into three explicit decision tiers:
// mandatory corrections, optional improvements, and speculative ideas.
type DiscoveryActionTier string

const (
	ActionTierMandatoryCorrection DiscoveryActionTier = "mandatory_correction"
	ActionTierOptionalImprovement DiscoveryActionTier = "optional_improvement"
	ActionTierSpeculativeIdea     DiscoveryActionTier = "speculative_idea"
)

// IsValid reports whether t is a recognized DiscoveryActionTier.
func (t DiscoveryActionTier) IsValid() bool {
	switch t {
	case ActionTierMandatoryCorrection, ActionTierOptionalImprovement, ActionTierSpeculativeIdea:
		return true
	default:
		return false
	}
}

// RecommendationBucket classifies proactive recommendations into 4 explicit buckets
// while preserving 100% compatibility with the 3-tier DiscoveryActionTier taxonomy.
type RecommendationBucket string

const (
	BucketMandatoryCorrection RecommendationBucket = "mandatory_correction"
	BucketValuableImprovement RecommendationBucket = "valuable_improvement"
	BucketProductOpportunity  RecommendationBucket = "product_opportunity"
	BucketSpeculativeIdea     RecommendationBucket = "speculative_idea"
)

// AllRecommendationBuckets returns all 4 supported RecommendationBucket values in canonical order.
func AllRecommendationBuckets() []RecommendationBucket {
	return []RecommendationBucket{
		BucketMandatoryCorrection,
		BucketValuableImprovement,
		BucketProductOpportunity,
		BucketSpeculativeIdea,
	}
}

// IsValid reports whether b is a recognized RecommendationBucket.
func (b RecommendationBucket) IsValid() bool {
	return IsValidRecommendationBucket(b)
}

// IsValidRecommendationBucket reports whether b is one of the 4 canonical RecommendationBucket values.
func IsValidRecommendationBucket(b RecommendationBucket) bool {
	switch b {
	case BucketMandatoryCorrection, BucketValuableImprovement, BucketProductOpportunity, BucketSpeculativeIdea:
		return true
	default:
		return false
	}
}

// NormalizeRecommendationBucket normalizes raw bucket strings (including common aliases and
// legacy DiscoveryActionTier literals) into a canonical RecommendationBucket, returning ""
// when unrecognized.
func NormalizeRecommendationBucket(raw string) RecommendationBucket {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, " ", "_")
	switch norm {
	case string(BucketMandatoryCorrection), "mandatory", "required_fix", "must_fix":
		return BucketMandatoryCorrection
	case string(BucketValuableImprovement), "optional_improvement", "improvement", "engineering_improvement":
		return BucketValuableImprovement
	case string(BucketProductOpportunity), "product", "product_idea", "feature_opportunity":
		return BucketProductOpportunity
	case string(BucketSpeculativeIdea), "speculative", "speculative_future_idea":
		return BucketSpeculativeIdea
	default:
		return ""
	}
}

// FilteredOpportunityDecision records an opportunity that was explicitly deferred or rejected
// by opportunity-judgment rules (e.g. duplicate overlap, low priority, or simpler alternative).
type FilteredOpportunityDecision struct {
	ID                 string               `json:"id"`
	Title              string               `json:"title"`
	Bucket             RecommendationBucket `json:"bucket,omitempty"`
	Disposition        string               `json:"disposition"` // "deferred" | "rejected"
	ReasonCodes        []string             `json:"reason_codes,omitempty"`
	Rationale          string               `json:"rationale,omitempty"`
	SimplerAlternative string               `json:"simpler_alternative,omitempty"`
	OverlappingRefs    []string             `json:"overlapping_refs,omitempty"`
}

// DiscoveryRankingSummary summarizes opportunity tier counts and low-value noise pruning.
// OptionalImprovements == ValuableImprovements + ProductOpportunities for 100% legacy compatibility.
type DiscoveryRankingSummary struct {
	MandatoryCorrections  int                           `json:"mandatory_corrections"`
	OptionalImprovements  int                           `json:"optional_improvements"`
	ValuableImprovements  int                           `json:"valuable_improvements"`
	ProductOpportunities  int                           `json:"product_opportunities"`
	SpeculativeIdeas      int                           `json:"speculative_ideas"`
	PrunedLowValueCount   int                           `json:"pruned_low_value_count,omitempty"`
	FilteredOpportunities []FilteredOpportunityDecision `json:"filtered_opportunities,omitempty"`
}

// DiscoveryOpportunity describes a prioritized missing capability, quality gap, or evolution risk.
type DiscoveryOpportunity struct {
	ID                         string                  `json:"id"`
	Title                      string                  `json:"title"`
	Perspective                DiscoveryPerspective    `json:"perspective"`
	Classification             DiscoveryClassification `json:"classification,omitempty"`
	ActionTier                 DiscoveryActionTier     `json:"action_tier,omitempty"`
	Bucket                     RecommendationBucket    `json:"recommendation_bucket,omitempty"`
	SourceKind                 string                  `json:"source_kind,omitempty"` // static_analysis | model_inference
	EvolutionCategory          EvolutionRiskCategory   `json:"evolution_category,omitempty"`
	EpistemicTier              EpistemicTier           `json:"epistemic_tier"`
	WhatIsMissing              string                  `json:"what_is_missing"`
	WhyItMatters               string                  `json:"why_it_matters"`
	Problem                    string                  `json:"problem,omitempty"`
	ImpactScope                string                  `json:"impact_scope,omitempty"`
	WhyWorthHandling           string                  `json:"why_worth_handling,omitempty"`
	AffectedWorkflow           string                  `json:"affected_workflow,omitempty"`
	EvidenceRefs               []string                `json:"evidence_refs,omitempty"`
	ConsequenceIfUnresolved    string                  `json:"consequence_if_unresolved,omitempty"`
	RecommendedSolution        string                  `json:"recommended_solution,omitempty"`
	Alternatives               []string                `json:"alternatives,omitempty"`
	EstimatedCost              string                  `json:"estimated_cost,omitempty"`
	ExpectedBenefit            string                  `json:"expected_benefit,omitempty"`
	PotentialSideEffects       []string                `json:"potential_side_effects,omitempty"`
	VerificationMethod         string                  `json:"verification_method,omitempty"`
	Assumptions                []string                `json:"assumptions,omitempty"`
	UserValue                  int                     `json:"user_value"`
	EngineeringImpact          int                     `json:"engineering_impact"`
	ImplementationCost         int                     `json:"implementation_cost"`
	TechnicalRisk              int                     `json:"technical_risk"`
	DependencyImpact           int                     `json:"dependency_impact,omitempty"`
	LongTermMaintenanceBenefit int                     `json:"long_term_maintenance_benefit,omitempty"`
	FunctionalImpact           int                     `json:"functional_impact,omitempty"`
	MaintenanceCost            int                     `json:"maintenance_cost,omitempty"`
	ExistingCapabilityOverlap  string                  `json:"existing_capability_overlap,omitempty"` // "none" | "partial" | "duplicate"
	OverlappingCapabilityRefs  []string                `json:"overlapping_capability_refs,omitempty"`
	TimingUrgency              string                  `json:"timing_urgency,omitempty"` // "now" | "next_milestone" | "defer_until_needed"
	UrgencyRationale           string                  `json:"urgency_rationale,omitempty"`
	SimplerAlternative         string                  `json:"simpler_alternative,omitempty"`
	JudgmentFlags              []string                `json:"judgment_flags,omitempty"`
	Disposition                string                  `json:"disposition,omitempty"` // "recommended" | "deferred" | "rejected"
	DispositionReason          string                  `json:"disposition_reason,omitempty"`
	Confidence                 float64                 `json:"confidence"`
	PriorityScore              float64                 `json:"priority_score"`
	ReconsiderationJustified   bool                    `json:"reconsideration_justified,omitempty"`
	ReconsiderationReason      string                  `json:"reconsideration_reason,omitempty"`
}

// ReasoningExecutionStatus classifies the honest runtime reasoning execution state across
// project intelligence operations (Phase 9).
type ReasoningExecutionStatus string

const (
	ReasoningStatusStaticOnly          ReasoningExecutionStatus = "static_only"
	ReasoningStatusSingleModel         ReasoningExecutionStatus = "single_model"
	ReasoningStatusMultiModel          ReasoningExecutionStatus = "multi_model"
	ReasoningStatusDeepImprovement     ReasoningExecutionStatus = "deep_improvement"
	ReasoningStatusDegraded            ReasoningExecutionStatus = "degraded"
	ReasoningStatusProviderUnavailable ReasoningExecutionStatus = "provider_unavailable"
	ReasoningStatusBudgetExhausted     ReasoningExecutionStatus = "budget_exhausted"
)

// AllReasoningExecutionStatuses returns all 7 supported ReasoningExecutionStatus values in canonical order.
func AllReasoningExecutionStatuses() []ReasoningExecutionStatus {
	return []ReasoningExecutionStatus{
		ReasoningStatusStaticOnly,
		ReasoningStatusSingleModel,
		ReasoningStatusMultiModel,
		ReasoningStatusDeepImprovement,
		ReasoningStatusDegraded,
		ReasoningStatusProviderUnavailable,
		ReasoningStatusBudgetExhausted,
	}
}

// IsValid reports whether s is a recognized ReasoningExecutionStatus.
func (s ReasoningExecutionStatus) IsValid() bool {
	switch s {
	case ReasoningStatusStaticOnly,
		ReasoningStatusSingleModel,
		ReasoningStatusMultiModel,
		ReasoningStatusDeepImprovement,
		ReasoningStatusDegraded,
		ReasoningStatusProviderUnavailable,
		ReasoningStatusBudgetExhausted:
		return true
	default:
		return false
	}
}

// Label returns the canonical user-facing label for s, or "" for an unrecognized status.
func (s ReasoningExecutionStatus) Label() string {
	switch s {
	case ReasoningStatusStaticOnly:
		return "Static Only"
	case ReasoningStatusSingleModel:
		return "Single Model"
	case ReasoningStatusMultiModel:
		return "Multi-Model"
	case ReasoningStatusDeepImprovement:
		return "Deep Improvement"
	case ReasoningStatusDegraded:
		return "Degraded"
	case ReasoningStatusProviderUnavailable:
		return "Provider Unavailable"
	case ReasoningStatusBudgetExhausted:
		return "Budget Exhausted"
	default:
		return ""
	}
}

// ModelIndependentAnalysis summarizes one model's independent tool-free engineering reasoning pass.
type ModelIndependentAnalysis struct {
	ModelAlias       string   `json:"model_alias"`
	ModelFamily      string   `json:"model_family,omitempty"`
	AddedItemCount   int      `json:"added_item_count"`
	AddedItemIDs     []string `json:"added_item_ids,omitempty"`
	RejectedCount    int      `json:"rejected_count,omitempty"`
	EvidenceRefsUsed []string `json:"evidence_refs_used,omitempty"`
}

// ModelRebuttalNote captures a single bounded evidence-based challenge or corroboration across models.
type ModelRebuttalNote struct {
	ReviewerAlias string        `json:"reviewer_alias"`
	TargetID      string        `json:"target_id"`
	Stance        string        `json:"stance"` // CORROBORATE | CHALLENGE | REFINE
	Rationale     string        `json:"rationale"`
	EvidenceRefs  []string      `json:"evidence_refs,omitempty"`
	EpistemicTier EpistemicTier `json:"epistemic_tier"`
}

// ReasoningLayerRecord records one deterministic or model-assisted reasoning layer's
// actual execution outcome for transparent observability and honest degradation reporting.
type ReasoningLayerRecord struct {
	Layer      string   `json:"layer"`
	Status     string   `json:"status"` // executed | skipped | degraded | cached
	Reason     string   `json:"reason,omitempty"`
	ModelsUsed []string `json:"models_used,omitempty"`
	DurationMs int64    `json:"duration_ms,omitempty"`
}

// ActionableRecommendation summarizes a prioritized recommendation with rationale and evidence
// for developer-facing UX summaries.
type ActionableRecommendation struct {
	ID           string              `json:"id,omitempty"`
	Title        string              `json:"title"`
	ActionTier   DiscoveryActionTier `json:"action_tier,omitempty"`
	Why          string              `json:"why"`
	EvidenceRefs []string            `json:"evidence_refs,omitempty"`
	Confidence   float64             `json:"confidence,omitempty"`
	SourceKind   string              `json:"source_kind,omitempty"`
}

// EngineeringSummary provides a concise developer-facing summary of what was understood,
// discovered, recommended, which models contributed, what is verified vs uncertain,
// and concrete optional next executable tasks.
type EngineeringSummary struct {
	Understood                 string                     `json:"understood"`
	Discovered                 []string                   `json:"discovered,omitempty"`
	Recommendations            []ActionableRecommendation `json:"recommendations,omitempty"`
	ContributingModels         []string                   `json:"contributing_models,omitempty"`
	VerifiedCount              int                        `json:"verified_count"`
	StronglySupportedCount     int                        `json:"strongly_supported_count,omitempty"`
	InferredCount              int                        `json:"inferred_count"`
	SpeculativeCount           int                        `json:"speculative_count,omitempty"`
	DisagreementHighlights     []string                   `json:"disagreement_highlights,omitempty"`
	AdjudicationHighlights     []string                   `json:"adjudication_highlights,omitempty"`
	Uncertainties              []string                   `json:"uncertainties,omitempty"`
	NextExecutableTasks        []string                   `json:"next_executable_tasks,omitempty"`
	ReasoningStatus            ReasoningExecutionStatus   `json:"reasoning_status,omitempty"`
	ReasoningStatusLabel       string                     `json:"reasoning_status_label,omitempty"`
	ReasoningStatusExplanation string                     `json:"reasoning_status_explanation,omitempty"`
	DeeperReasoningHint        string                     `json:"deeper_reasoning_hint,omitempty"`
}

// ModelReasoningSummary separates deterministic static facts from model-assisted inference,
// cross-model rebuttals, novelty caching, executed layers, degradation state, and synthesis guidance.
type ModelReasoningSummary struct {
	Mode                       string                     `json:"mode"`                   // single_model | independent_multi_model | same_family_multi_model | static_only_degraded
	TriggerMode                string                     `json:"trigger_mode,omitempty"` // explicit_model | adaptive | static_only
	TaskType                   TaskType                   `json:"task_type,omitempty"`
	HostFamily                 string                     `json:"host_family,omitempty"`
	ReasoningDepth             string                     `json:"reasoning_depth,omitempty"`
	NoveltyKey                 string                     `json:"novelty_key,omitempty"`
	ReusedCachedSynthesis      bool                       `json:"reused_cached_synthesis,omitempty"`
	Degraded                   bool                       `json:"degraded,omitempty"`
	DegradedReason             string                     `json:"degraded_reason,omitempty"`
	CallsUsed                  int                        `json:"calls_used,omitempty"`
	MaxModelCalls              int                        `json:"max_model_calls,omitempty"`
	StaticConfirmedCount       int                        `json:"static_confirmed_count"`
	StaticFactCount            int                        `json:"static_fact_count,omitempty"`
	StaticInferredCount        int                        `json:"static_inferred_count,omitempty"`
	ModelInferredCount         int                        `json:"model_inferred_count"`
	IndependentAnalyses        []ModelIndependentAnalysis `json:"independent_analyses,omitempty"`
	Rebuttals                  []ModelRebuttalNote        `json:"rebuttals,omitempty"`
	Disagreements              []ModelDisagreement        `json:"disagreements,omitempty"`
	Adjudications              []ProposalAdjudication     `json:"adjudications,omitempty"`
	RebuttalStoppedNoNovel     bool                       `json:"rebuttal_stopped_no_novelty,omitempty"`
	ExecutedLayers             []ReasoningLayerRecord     `json:"executed_layers,omitempty"`
	SynthesisGuidance          string                     `json:"synthesis_guidance,omitempty"`
	ReasoningStatus            ReasoningExecutionStatus   `json:"reasoning_status,omitempty"`
	ReasoningStatusLabel       string                     `json:"reasoning_status_label,omitempty"`
	ReasoningStatusExplanation string                     `json:"reasoning_status_explanation,omitempty"`
	DeeperReasoningHint        string                     `json:"deeper_reasoning_hint,omitempty"`
}

// ImpactDimensionDetail captures blast-radius impact along one of the 9 impact dimensions.
type ImpactDimensionDetail struct {
	Dimension     string        `json:"dimension"`
	Severity      string        `json:"severity"` // low | medium | high
	EpistemicTier EpistemicTier `json:"epistemic_tier"`
	Summary       string        `json:"summary"`
	AffectedItems []string      `json:"affected_items,omitempty"`
	EvidenceRefs  []string      `json:"evidence_refs,omitempty"`
	Stale         bool          `json:"stale,omitempty"`
}

// RequirementConflict flags a potential tension between a proposed change and existing requirements or decisions.
type RequirementConflict struct {
	ID            string        `json:"id"`
	Summary       string        `json:"summary"`
	SourceKind    string        `json:"source_kind"`
	ReferenceID   string        `json:"reference_id,omitempty"`
	EvidenceRefs  []string      `json:"evidence_refs,omitempty"`
	EpistemicTier EpistemicTier `json:"epistemic_tier"`
}

// SimplificationOpportunity highlights redundant or overly complex paths that a change could streamline.
type SimplificationOpportunity struct {
	ID              string        `json:"id"`
	Summary         string        `json:"summary"`
	AffectedPaths   []string      `json:"affected_paths,omitempty"`
	ExpectedBenefit string        `json:"expected_benefit,omitempty"`
	EpistemicTier   EpistemicTier `json:"epistemic_tier"`
}

// SystemImpactReport synthesizes multi-dimensional change impact, conflicts, and cross-session history.
type SystemImpactReport struct {
	WorkspaceHash               string                      `json:"workspace_hash"`
	TargetPaths                 []string                    `json:"target_paths,omitempty"`
	ProposedChange              string                      `json:"proposed_change,omitempty"`
	RelatedModules              ImpactDimensionDetail       `json:"related_modules"`
	PublicInterfaces            ImpactDimensionDetail       `json:"public_interfaces"`
	ExistingBehavior            ImpactDimensionDetail       `json:"existing_behavior"`
	DataStructures              ImpactDimensionDetail       `json:"data_structures"`
	Dependencies                ImpactDimensionDetail       `json:"dependencies"`
	AffectedTests               ImpactDimensionDetail       `json:"affected_tests"`
	Performance                 ImpactDimensionDetail       `json:"performance"`
	UserExperience              ImpactDimensionDetail       `json:"user_experience"`
	BackwardCompatibility       ImpactDimensionDetail       `json:"backward_compatibility"`
	RequirementConflicts        []RequirementConflict       `json:"requirement_conflicts,omitempty"`
	SimplificationOpportunities []SimplificationOpportunity `json:"simplification_opportunities,omitempty"`
	CrossSessionRefs            []CrossSessionRef           `json:"cross_session_refs,omitempty"`
	ClosureVerified             bool                        `json:"closure_verified"`
	InventoryDrifted            bool                        `json:"inventory_drifted"`
	StalePaths                  []string                    `json:"stale_paths,omitempty"`
	Warnings                    []string                    `json:"warnings,omitempty"`
	GeneratedAt                 time.Time                   `json:"generated_at"`
}

// AutoReviewSchemaVersion identifies the on-disk schema version of AutoReviewReport (Phase 10).
const AutoReviewSchemaVersion = "auto_review_v1"

// AutoReviewFinding represents one defect or improvement item produced by automatic local review.
type AutoReviewFinding struct {
	ID             string `json:"id"`
	Severity       string `json:"severity,omitempty"`
	Category       string `json:"category,omitempty"`
	Title          string `json:"title"`
	Description    string `json:"description,omitempty"`
	FilePath       string `json:"file_path,omitempty"`
	Line           int    `json:"line,omitempty"`
	Grounded       bool   `json:"grounded"`
	ModelAlias     string `json:"model_alias,omitempty"`
	ProviderFamily string `json:"provider_family,omitempty"`
	SuggestedFix   string `json:"suggested_fix,omitempty"`
}

// AutoReviewDisagreement records a cross-model disagreement observed during automatic local review.
type AutoReviewDisagreement struct {
	Topic             string            `json:"topic"`
	Positions         map[string]string `json:"positions,omitempty"`
	PrimaryResolution string            `json:"primary_resolution,omitempty"`
}

// AutoReviewClaim tracks active single-flight worker ownership for a workspace local review.
type AutoReviewClaim struct {
	OwnerToken     string    `json:"owner_token"`
	PID            int       `json:"pid"`
	ClaimedAt      time.Time `json:"claimed_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	SnapshotID     string    `json:"snapshot_id,omitempty"`
	Generation     uint64    `json:"generation,omitempty"`
	HostClientName string    `json:"host_client_name,omitempty"`
	CallerFamily   string    `json:"caller_family,omitempty"`
}

// AutoReviewReport persists a digest-verified local multi-model review result outside the workspace.
// Auto-reviews are strictly advisory and never authorize Git delivery or mint PassBinding (INV-1).
type AutoReviewReport struct {
	SchemaVersion         string                   `json:"schema_version"`
	ReviewID              string                   `json:"review_id"`
	WorkspaceHash         string                   `json:"workspace_hash"`
	WorkspacePath         string                   `json:"workspace_path"`
	SnapshotID            string                   `json:"snapshot_id"`
	Generation            uint64                   `json:"generation,omitempty"`
	Status                string                   `json:"status"` // idle | debounced | queued_busy | running | completed | degraded | provider_unavailable | budget_exhausted | static_only
	ReasoningStatus       ReasoningExecutionStatus `json:"reasoning_status,omitempty"`
	ReasoningWhy          string                   `json:"reasoning_why,omitempty"`
	ModelsUsed            []string                 `json:"models_used,omitempty"`
	ProviderFamilies      []string                 `json:"provider_families,omitempty"`
	ChangedFiles          []string                 `json:"changed_files,omitempty"`
	StagedFiles           []string                 `json:"staged_files,omitempty"`
	UnstagedFiles         []string                 `json:"unstaged_files,omitempty"`
	UntrackedFiles        []string                 `json:"untracked_files,omitempty"`
	DeletedFiles          []string                 `json:"deleted_files,omitempty"`
	RenamedFiles          []string                 `json:"renamed_files,omitempty"`
	StaticFacts           []string                 `json:"static_facts,omitempty"`
	ConfirmedIssues       []AutoReviewFinding      `json:"confirmed_issues,omitempty"`
	SuggestedImprovements []AutoReviewFinding      `json:"suggested_improvements,omitempty"`
	Disagreements         []AutoReviewDisagreement `json:"disagreements,omitempty"`
	PrimarySynthesis      string                   `json:"primary_synthesis,omitempty"`
	CostUSD               float64                  `json:"cost_usd,omitempty"`
	DurationMs            int64                    `json:"duration_ms,omitempty"`
	Truncated             bool                     `json:"truncated,omitempty"`
	OmittedFiles          []string                 `json:"omitted_files,omitempty"`
	IncompleteReason      string                   `json:"incomplete_reason,omitempty"`
	Deduped               bool                     `json:"deduped,omitempty"`
	DeliveredToHost       bool                     `json:"delivered_to_host,omitempty"`
	DeliveredAt           *time.Time               `json:"delivered_at,omitempty"`
	CreatedAt             time.Time                `json:"created_at"`
	DigestVerified        bool                     `json:"digest_verified,omitempty"`
	RecordDigest          string                   `json:"record_digest,omitempty"`
}

// PublicationValidationSchemaVersion identifies the schema version of PublicationValidationReceipt (Phase 10).
const PublicationValidationSchemaVersion = "pub_val_v1"

// PublicationConfinementSandboxWrapper identifies sandbox-wrapper confined validation provenance (F-002).
const PublicationConfinementSandboxWrapper = "sandbox_wrapper"

// PublicationValidationReceipt binds materialized-tree validation results to an exact prospective Git tree.
type PublicationValidationReceipt struct {
	SchemaVersion      string         `json:"schema_version"`
	ReceiptID          string         `json:"receipt_id"`
	WorkspaceHash      string         `json:"workspace_hash"`
	WorkspacePath      string         `json:"workspace_path"`
	BaseHeadSHA        string         `json:"base_head_sha"`
	ProspectiveTreeSHA string         `json:"prospective_tree_sha"`
	ValidatedPaths     []string       `json:"validated_paths,omitempty"`
	ValidationCommands []string       `json:"validation_commands,omitempty"`
	ExitCodes          map[string]int `json:"exit_codes,omitempty"`
	Confined           bool           `json:"confined"`
	ConfinementMode    string         `json:"confinement_mode,omitempty"`
	ValidatedAt        time.Time      `json:"validated_at"`
	ExpiresAt          time.Time      `json:"expires_at"`
	RecordDigest       string         `json:"record_digest"`
}

// PublicationRecordSchemaVersion identifies the schema version of PublicationRecord (Phase 10).
const PublicationRecordSchemaVersion = "pub_record_v1"

// PublicationRecord persists a digest-verified feature-branch commit/push publication record.
type PublicationRecord struct {
	SchemaVersion           string    `json:"schema_version"`
	PublicationID           string    `json:"publication_id"`
	WorkspaceHash           string    `json:"workspace_hash"`
	WorkspacePath           string    `json:"workspace_path"`
	Branch                  string    `json:"branch"`
	Remote                  string    `json:"remote,omitempty"`
	DestinationRef          string    `json:"destination_ref,omitempty"`
	CommitSHA               string    `json:"commit_sha,omitempty"`
	TreeSHA                 string    `json:"tree_sha,omitempty"`
	ValidationReceiptID     string    `json:"validation_receipt_id,omitempty"`
	ValidationReceiptDigest string    `json:"validation_receipt_digest,omitempty"`
	Committed               bool      `json:"committed"`
	Pushed                  bool      `json:"pushed"`
	RecoveryCommands        []string  `json:"recovery_commands,omitempty"`
	PublishedAt             time.Time `json:"published_at"`
	RecordDigest            string    `json:"record_digest"`
}

// HostCapabilityEntry describes verified vs experimental hook lifecycle support for one coding host.
type HostCapabilityEntry struct {
	Host               string   `json:"host"`
	ConfigPath         string   `json:"config_path"`
	Layout             string   `json:"layout"`
	VerifiedEvents     []string `json:"verified_events,omitempty"`
	ExperimentalEvents []string `json:"experimental_events,omitempty"`
	OutputContract     string   `json:"output_contract,omitempty"`
	FallbackCommands   []string `json:"fallback_commands,omitempty"`
}

// WorkflowObjectiveView summarizes the current active grant or non-authorizing objective hint.
type WorkflowObjectiveView struct {
	Status                 string     `json:"status"` // active | advisory_hint | none
	GrantID                string     `json:"grant_id,omitempty"`
	DefaultAuditID         string     `json:"default_audit_id,omitempty"`
	Summary                string     `json:"summary,omitempty"`
	ScopePaths             []string   `json:"scope_paths,omitempty"`
	SelectedOpportunityIDs []string   `json:"selected_opportunity_ids,omitempty"`
	IssuedBy               string     `json:"issued_by,omitempty"`
	ExpiresAt              *time.Time `json:"expires_at,omitempty"`
}

// WorkflowLocalChangesView summarizes the live local Git snapshot without mutating the workspace.
type WorkflowLocalChangesView struct {
	CanonicalSnapshotID string   `json:"canonical_snapshot_id,omitempty"`
	Branch              string   `json:"branch,omitempty"`
	HeadSHA             string   `json:"head_sha,omitempty"`
	Clean               bool     `json:"clean"`
	StagedFiles         []string `json:"staged_files,omitempty"`
	UnstagedFiles       []string `json:"unstaged_files,omitempty"`
	UntrackedFiles      []string `json:"untracked_files,omitempty"`
	DeletedFiles        []string `json:"deleted_files,omitempty"`
	RenamedFiles        []string `json:"renamed_files,omitempty"`
}

// WorkflowModelsView summarizes participating host and external reviewer models and hook capabilities.
type WorkflowModelsView struct {
	HostFamily               string                `json:"host_family,omitempty"`
	ConfiguredExternalModels []string              `json:"configured_external_models,omitempty"`
	ExternalFamilies         []string              `json:"external_families,omitempty"`
	HostCapabilities         []HostCapabilityEntry `json:"host_capabilities,omitempty"`
}

// WorkflowLocalReviewView summarizes the latest persisted local auto-review and its freshness against live code.
type WorkflowLocalReviewView struct {
	Freshness           string                   `json:"freshness"` // NOT_RUN | FRESH | STALE
	DigestVerified      bool                     `json:"digest_verified"`
	Status              string                   `json:"status,omitempty"`
	ReasoningStatus     ReasoningExecutionStatus `json:"reasoning_status,omitempty"`
	ReasoningWhy        string                   `json:"reasoning_why,omitempty"`
	ModelsUsed          []string                 `json:"models_used,omitempty"`
	ProviderFamilies    []string                 `json:"provider_families,omitempty"`
	CostUSD             float64                  `json:"cost_usd,omitempty"`
	DurationMs          int64                    `json:"duration_ms,omitempty"`
	IncompleteReason    string                   `json:"incomplete_reason,omitempty"`
	PendingGeneration   uint64                   `json:"pending_generation,omitempty"`
	CompletedGeneration uint64                   `json:"completed_generation,omitempty"`
	Report              *AutoReviewReport        `json:"report,omitempty"`
}

// WorkflowIssueItem represents one confirmed issue surfaced in the consolidated workflow status view.
type WorkflowIssueItem struct {
	Source   string `json:"source"` // local_review | audit
	ID       string `json:"id"`
	Severity string `json:"severity,omitempty"`
	Title    string `json:"title"`
	FilePath string `json:"file_path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Grounded bool   `json:"grounded"`
}

// WorkflowImprovementItem represents one suggested improvement surfaced in consolidated workflow status.
type WorkflowImprovementItem struct {
	Source   string `json:"source"`
	Bucket   string `json:"bucket,omitempty"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Summary  string `json:"summary,omitempty"`
	Optional bool   `json:"optional"`
}

// WorkflowDisagreementItem represents one cross-model disagreement surfaced in consolidated workflow status.
type WorkflowDisagreementItem struct {
	Source     string            `json:"source"`
	Topic      string            `json:"topic"`
	Positions  map[string]string `json:"positions,omitempty"`
	Resolution string            `json:"resolution,omitempty"`
}

// WorkflowTestRecord summarizes one observed test execution and its freshness against live code.
type WorkflowTestRecord struct {
	Source     string     `json:"source"`
	Command    string     `json:"command"`
	ExitCode   int        `json:"exit_code"`
	Passed     bool       `json:"passed"`
	Freshness  string     `json:"freshness"` // FRESH | STALE | NOT_RUN
	RecordedAt *time.Time `json:"recorded_at,omitempty"`
}

// WorkflowRepairsView summarizes improvement task milestone counts and any active blockers.
type WorkflowRepairsView struct {
	Total                int      `json:"total"`
	Open                 int      `json:"open"`
	InProgress           int      `json:"in_progress"`
	Implemented          int      `json:"implemented"`
	Verified             int      `json:"verified"`
	Regressed            int      `json:"regressed"`
	AwaitingConfirmation int      `json:"awaiting_confirmation"`
	Blockers             []string `json:"blockers,omitempty"`
}

// WorkflowVerificationBadges surfaces 5 distinct non-conflated authority and verification badges.
type WorkflowVerificationBadges struct {
	LocalAdvisoryReview         string   `json:"local_advisory_review"` // NOT_RUN | FRESH_CLEAN | FRESH_ISSUES_FOUND | STALE | DEGRADED | BUDGET_EXHAUSTED | PROVIDER_UNAVAILABLE
	WriteAuthorization          string   `json:"write_authorization"`   // DENIED | GLOBAL_ALLOW_WRITES | WORKSPACE_SCOPED_GRANT
	WriteScopePaths             []string `json:"write_scope_paths,omitempty"`
	PendingConfirmations        int      `json:"pending_confirmations"`
	PendingConfirmationTaskIDs  []string `json:"pending_confirmation_task_ids,omitempty"`
	IndependentTaskVerification string   `json:"independent_task_verification"` // NONE | IMPLEMENTED_PENDING_VERIFY | VERIFIED | REGRESSED
	ProtectedGitDeliveryAuth    string   `json:"protected_git_delivery_auth"`   // NOT_REQUIRED_FEATURE_BRANCH | AUTHORIZED_PASS | AUTHORIZED_HUMAN | APPROVAL_REQUIRED
}

// WorkflowGitPublicationView summarizes branch protection, opt-in publication policy, and latest publication state.
type WorkflowGitPublicationView struct {
	CurrentBranch             string             `json:"current_branch,omitempty"`
	IsProtectedBranch         bool               `json:"is_protected_branch"`
	AutoCommitFeatureBranches bool               `json:"auto_commit_feature_branches"`
	AutoPushFeatureBranches   bool               `json:"auto_push_feature_branches"`
	AllowedRemoteNames        []string           `json:"allowed_remote_names,omitempty"`
	AllowedBranchPatterns     []string           `json:"allowed_branch_patterns,omitempty"`
	Status                    string             `json:"status"` // not_published | committed | pushed
	LatestPublication         *PublicationRecord `json:"latest_publication,omitempty"`
	NextAction                string             `json:"next_action,omitempty"`
}

// WorkspaceWorkflowStatus is the single consolidated 11-field developer-facing workflow status view
// shared identically by CLI `crossverify status` and MCP `verify_project(action="workflow_status")`.
type WorkspaceWorkflowStatus struct {
	WorkspacePath         string                     `json:"workspace_path"`
	WorkspaceHash         string                     `json:"workspace_hash"`
	GeneratedAt           time.Time                  `json:"generated_at"`
	CurrentObjective      WorkflowObjectiveView      `json:"current_objective"`
	LocalChanges          WorkflowLocalChangesView   `json:"local_changes"`
	ParticipatingModels   WorkflowModelsView         `json:"participating_models"`
	LocalReview           WorkflowLocalReviewView    `json:"local_review"`
	ConfirmedIssues       []WorkflowIssueItem        `json:"confirmed_issues"`
	SuggestedImprovements []WorkflowImprovementItem  `json:"suggested_improvements"`
	Disagreements         []WorkflowDisagreementItem `json:"disagreements"`
	TestsExecuted         []WorkflowTestRecord       `json:"tests_executed"`
	RepairsCompleted      WorkflowRepairsView        `json:"repairs_completed"`
	VerificationStatus    WorkflowVerificationBadges `json:"verification_status"`
	GitPublication        WorkflowGitPublicationView `json:"git_publication"`
}

// DefaultHostCapabilities returns the verified per-host hook capability and registration
// matrix shared across orchestrator workflow status and host setup guidance without creating
// a package dependency from internal/orchestrator to internal/hook.
func DefaultHostCapabilities() []HostCapabilityEntry {
	return []HostCapabilityEntry{
		{
			Host:               "antigravity",
			ConfigPath:         "~/.gemini/config/plugins/crossverify/hooks.json",
			Layout:             "named_groups",
			VerifiedEvents:     []string{"PreToolUse", "PreInvocation", "PostToolUse", "Stop"},
			ExperimentalEvents: nil,
			OutputContract:     `strict protojson (exit 0): PostToolUse->{}; PreInvocation->injectSteps.systemMessage or {}; Stop->{} or {"decision":"continue","reason":"..."}`,
			FallbackCommands:   []string{"crossverify authorize", "crossverify review"},
		},
		{
			Host:               "claude",
			ConfigPath:         "~/.claude/settings.json",
			Layout:             "hooks_map",
			VerifiedEvents:     []string{"PreToolUse", "UserPromptSubmit", "PostToolUse", "Stop"},
			ExperimentalEvents: nil,
			OutputContract:     `PreToolUse exit 0/2; lifecycle events stdout JSON {"hookSpecificOutput":{"hookEventName":"...","additionalContext":"..."}} exit 0 (empty stdout when idle)`,
			FallbackCommands:   []string{"crossverify authorize", "crossverify review"},
		},
		{
			Host:               "codex",
			ConfigPath:         "~/.codex/hooks.json",
			Layout:             "hooks_map",
			VerifiedEvents:     []string{"PreToolUse"},
			ExperimentalEvents: []string{"UserPromptSubmit", "PostToolUse", "Stop"},
			OutputContract:     `PreToolUse exit 0/2; experimental lifecycle events emit hookSpecificOutput.additionalContext exit 0`,
			FallbackCommands:   []string{"crossverify authorize", "crossverify review"},
		},
	}
}
