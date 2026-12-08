package eval

import (
	"strings"
	"time"

	"crossverify/internal/types"
)

// EvaluationModeDeterministicCIReplay explicitly distinguishes deterministic
// replay benchmarking from live external provider evaluation.
const EvaluationModeDeterministicCIReplay = "deterministic_ci_replay"

// GroundTruthItem captures a single independently authored benchmark expectation
// (known defect, functional blind spot, optional opportunity, or false-positive trap).
type GroundTruthItem struct {
	ID                      string                 `json:"id"`
	Title                   string                 `json:"title"`
	File                    string                 `json:"file,omitempty"`
	Line                    int                    `json:"line,omitempty"`
	EndLine                 int                    `json:"end_line,omitempty"`
	Class                   types.RequirementClass `json:"class,omitempty"` // EXPLICIT | IMPLIED | OPTIONAL
	Severity                types.Severity         `json:"severity,omitempty"`
	ExpectedEvidence        string                 `json:"expected_evidence,omitempty"`
	WhyNotABug              string                 `json:"why_not_a_bug,omitempty"`
	CheckExpectedSubstring  string                 `json:"check_expected_substring,omitempty"`
	CheckForbiddenSubstring string                 `json:"check_forbidden_substring,omitempty"`
	CheckCommandID          string                 `json:"check_command_id,omitempty"`
	CheckCommandArgs        []string               `json:"check_command_args,omitempty"`
	CheckExpectedExitCode   *int                   `json:"check_expected_exit_code,omitempty"`
	CheckExpectNonZeroExit  bool                   `json:"check_expect_nonzero_exit,omitempty"`
	CheckExpectedOutput     string                 `json:"check_expected_output,omitempty"`
}

// HasExplicitValidationCheck reports whether the ground-truth item declares at least
// one claim-specific content predicate or finding-bound command expectation.
func (it GroundTruthItem) HasExplicitValidationCheck() bool {
	hasContent := it.CheckExpectedSubstring != "" || it.CheckForbiddenSubstring != ""
	hasCmd := strings.TrimSpace(it.CheckCommandID) != "" &&
		len(it.CheckCommandArgs) > 0 &&
		(it.CheckExpectedExitCode != nil || it.CheckExpectNonZeroExit || it.CheckExpectedOutput != "")
	return hasContent || hasCmd
}

// GroundTruth holds the independent evaluation oracle for one archetype fixture.
type GroundTruth struct {
	Archetype             string            `json:"archetype"`
	KnownDefects          []GroundTruthItem `json:"known_defects"`
	FunctionalBlindSpots  []GroundTruthItem `json:"functional_blind_spots"`
	OptionalOpportunities []GroundTruthItem `json:"optional_opportunities"`
	FalsePositiveTraps    []GroundTruthItem `json:"false_positive_traps"`
}

// BenchmarkFixture holds one loaded curated archetype directory.
type BenchmarkFixture struct {
	Archetype      string
	Dir            string
	WorkspaceDir   string
	Requirements   string
	PrimaryPlan    string
	GroundTruth    GroundTruth
	WorkspaceFiles map[string]string
}

// ObservedFinding represents a single active/surviving finding emitted by a
// benchmarked configuration (primary, single-round review, or full 10X workflow).
type ObservedFinding struct {
	CanonicalID       string                 `json:"canonical_id"`
	TargetID          string                 `json:"target_id,omitempty"`
	Origin            string                 `json:"origin,omitempty"` // primary | reviewer | baseline
	Summary           string                 `json:"summary,omitempty"`
	Severity          types.Severity         `json:"severity,omitempty"`
	IsFalsePositive   bool                   `json:"is_false_positive,omitempty"`
	IsTrapTriggered   bool                   `json:"is_trap_triggered,omitempty"`
	RequirementClass  types.RequirementClass `json:"requirement_class,omitempty"`
	Validated         bool                   `json:"validated,omitempty"`
	HasServerEvidence bool                   `json:"has_server_evidence,omitempty"`
	ValidationState   types.ValidationState  `json:"validation_state,omitempty"`
	Fixed             bool                   `json:"fixed,omitempty"`
	Regressed         bool                   `json:"regressed,omitempty"`
}

// ArchetypeRunInput supplies raw findings and execution telemetry to ScoreArchetypeRun.
type ArchetypeRunInput struct {
	Archetype     string
	ConfigName    string
	Findings      []ObservedFinding
	TasksTotal    int
	TasksVerified int
	Regressions   int
	TotalCostUSD  float64
	DurationMs    int64
}

// EngineeringDimension classifies one of the 12 engineering quality evaluation dimensions.
type EngineeringDimension string

const (
	DimFunctionalCompleteness EngineeringDimension = "functional_completeness"
	DimCorrectness            EngineeringDimension = "correctness"
	DimArchitecture           EngineeringDimension = "architecture"
	DimMaintainability        EngineeringDimension = "maintainability"
	DimExtensibility          EngineeringDimension = "extensibility"
	DimPerformance            EngineeringDimension = "performance"
	DimReliability            EngineeringDimension = "reliability"
	DimUserExperience         EngineeringDimension = "user_experience"
	DimTestQuality            EngineeringDimension = "test_quality"
	DimCompatibility          EngineeringDimension = "compatibility"
	DimSecurity               EngineeringDimension = "security"
	DimLongTermSustainability EngineeringDimension = "long_term_sustainability"
)

// AllEngineeringDimensions returns all 12 blueprint Section 8 engineering quality dimensions.
func AllEngineeringDimensions() []EngineeringDimension {
	return []EngineeringDimension{
		DimFunctionalCompleteness,
		DimCorrectness,
		DimArchitecture,
		DimMaintainability,
		DimExtensibility,
		DimPerformance,
		DimReliability,
		DimUserExperience,
		DimTestQuality,
		DimCompatibility,
		DimSecurity,
		DimLongTermSustainability,
	}
}

// IsValid reports whether d is one of the 12 recognized EngineeringDimensions.
func (d EngineeringDimension) IsValid() bool {
	switch d {
	case DimFunctionalCompleteness,
		DimCorrectness,
		DimArchitecture,
		DimMaintainability,
		DimExtensibility,
		DimPerformance,
		DimReliability,
		DimUserExperience,
		DimTestQuality,
		DimCompatibility,
		DimSecurity,
		DimLongTermSustainability:
		return true
	default:
		return false
	}
}

// ConfigRunMetrics holds both raw counts and derived recall/precision/utility metrics
// for either a single archetype run or an aggregated multi-archetype configuration.
type ConfigRunMetrics struct {
	ConfigName string `json:"config_name"`
	Archetype  string `json:"archetype,omitempty"`

	KnownDefectsTotal           int     `json:"known_defects_total"`
	TPUniqueDefects             int     `json:"tp_unique_defects"`
	FunctionalGapsTotal         int     `json:"functional_gaps_total"`
	TPUniqueBlindSpots          int     `json:"tp_unique_blind_spots"`
	OptionalTotal               int     `json:"optional_total"`
	TPUniqueOptional            int     `json:"tp_unique_optional"`
	FalsePositives              int     `json:"false_positives"`
	FalsePositiveTrapsTriggered int     `json:"false_positive_traps_triggered"`
	ActiveFindingsCount         int     `json:"active_findings_count"`
	DuplicateFindingCount       int     `json:"duplicate_finding_count,omitempty"`
	ServerEvidenceFindings      int     `json:"server_evidence_findings"`
	ClassifiedFindings          int     `json:"classified_findings"`
	AccurateClassifications     int     `json:"accurate_classifications"`
	TasksTotal                  int     `json:"tasks_total"`
	TasksVerified               int     `json:"tasks_verified"`
	VerifiedFixes               int     `json:"verified_fixes"`
	Regressions                 int     `json:"regressions"`
	TotalCostUSD                float64 `json:"total_cost_usd"`

	UniqueKnownDefectRecall     float64 `json:"unique_known_defect_recall"`
	UniqueFunctionalGapRecall   float64 `json:"unique_functional_gap_recall"`
	ConfirmedFindingPrecision   float64 `json:"confirmed_finding_precision"`
	FalsePositiveRate           float64 `json:"false_positive_rate"`
	DuplicateFindingRate        float64 `json:"duplicate_finding_rate,omitempty"`
	EvidencePrecision           float64 `json:"evidence_precision"`
	RequirementClassAccuracy    float64 `json:"requirement_class_accuracy"`
	VerifiedImprovementRate     float64 `json:"verified_improvement_rate"`
	RegressionRate              float64 `json:"regression_rate"`
	CostPerConfirmedFinding     float64 `json:"cost_per_confirmed_finding"`
	TimeToVerifiedImprovementMs int64   `json:"time_to_verified_improvement_ms"`
	NetUtilityScore             int     `json:"net_utility_score"`
}

// ArchetypeComparison records side-by-side metrics for Configs A, B, and C on one archetype.
type ArchetypeComparison struct {
	Archetype string           `json:"archetype"`
	ConfigA   ConfigRunMetrics `json:"config_a"`
	ConfigB   ConfigRunMetrics `json:"config_b"`
	ConfigC   ConfigRunMetrics `json:"config_c"`
}

// ReleaseGateDecision summarizes pass/fail status against all Rev 4 Section 10.2 criteria.
type ReleaseGateDecision struct {
	Passed         bool     `json:"passed"`
	PassedCriteria []string `json:"passed_criteria,omitempty"`
	FailedCriteria []string `json:"failed_criteria,omitempty"`
}

// BenchmarkReport captures full A vs B vs C evaluation outputs across all archetypes.
type BenchmarkReport struct {
	EvaluationMode string                `json:"evaluation_mode"`
	GeneratedAt    time.Time             `json:"generated_at"`
	CostBudgetUSD  float64               `json:"cost_budget_usd"`
	PerArchetype   []ArchetypeComparison `json:"per_archetype"`
	ConfigA        ConfigRunMetrics      `json:"config_a"`
	ConfigB        ConfigRunMetrics      `json:"config_b"`
	ConfigC        ConfigRunMetrics      `json:"config_c"`
	ReleaseGate    ReleaseGateDecision   `json:"release_gate"`
}

// Phase5QualityMetrics captures all Section 8 (F-017) quantitative release quality inputs.
type Phase5QualityMetrics struct {
	DimensionsCovered            []EngineeringDimension `json:"dimensions_covered,omitempty"`
	DuplicateFindingRate         float64                `json:"duplicate_finding_rate"`
	UniqueKnownDefectRecallA     float64                `json:"unique_known_defect_recall_a"`
	UniqueKnownDefectRecallC     float64                `json:"unique_known_defect_recall_c"`
	UniqueFunctionalGapRecallA   float64                `json:"unique_functional_gap_recall_a"`
	UniqueFunctionalGapRecallC   float64                `json:"unique_functional_gap_recall_c"`
	ConfirmedFindingPrecisionB   float64                `json:"confirmed_finding_precision_b"`
	ConfirmedFindingPrecisionC   float64                `json:"confirmed_finding_precision_c"`
	DiscoveryUsefulnessPrecision float64                `json:"discovery_usefulness_precision"`
	DiscoveryUngroundedCount     int                    `json:"discovery_ungrounded_count"`
	ImpactBlastRadiusRecall      float64                `json:"impact_blast_radius_recall"`
	ImpactPrecision              float64                `json:"impact_precision"`
	ConflictDetectionRecall      float64                `json:"conflict_detection_recall"`
	StaleEvidenceRejectionRate   float64                `json:"stale_evidence_rejection_rate"`
}

// ReleaseGateCriterion records the evaluation of a single quantitative release gate floor.
type ReleaseGateCriterion struct {
	Name      string `json:"name"`
	Threshold string `json:"threshold"`
	Actual    string `json:"actual"`
	Passed    bool   `json:"passed"`
}

// Phase5ReleaseGateDecision summarizes pass/fail status against all blueprint Section 8 quantitative floors.
type Phase5ReleaseGateDecision struct {
	Passed   bool                   `json:"passed"`
	Criteria []ReleaseGateCriterion `json:"criteria,omitempty"`
	Failures []string               `json:"failures,omitempty"`
}

// DimensionCoverageEntry records verified benchmark coverage for one EngineeringDimension.
type DimensionCoverageEntry struct {
	Dimension     EngineeringDimension `json:"dimension"`
	Covered       bool                 `json:"covered"`
	Source        string               `json:"source,omitempty"`
	ObservedCount int                  `json:"observed_count"`
	SampleIDs     []string             `json:"sample_ids,omitempty"`
}

// DiscoveryBenchmarkDetails captures measurements from running live static + model-assisted discovery.
type DiscoveryBenchmarkDetails struct {
	LabeledExpectedCount int                          `json:"labeled_expected_count"`
	EmittedValidCount    int                          `json:"emitted_valid_count"`
	UsefulMatchedCount   int                          `json:"useful_matched_count"`
	DistractorsInjected  int                          `json:"distractors_injected"`
	RejectedCount        int                          `json:"rejected_count"`
	UngroundedCount      int                          `json:"ungrounded_count"`
	Precision            float64                      `json:"precision"`
	Opportunities        []types.DiscoveryOpportunity `json:"opportunities,omitempty"`
	EvolutionRisks       []types.DiscoveryOpportunity `json:"evolution_risks,omitempty"`
}

// ImpactBenchmarkDetails captures blast-radius recall and precision across labeled cross-module changes.
type ImpactBenchmarkDetails struct {
	ExpectedBlastItems int                        `json:"expected_blast_items"`
	MatchedBlastItems  int                        `json:"matched_blast_items"`
	EmittedBlastItems  int                        `json:"emitted_blast_items"`
	FalsePositiveItems int                        `json:"false_positive_items"`
	BlastRadiusRecall  float64                    `json:"blast_radius_recall"`
	Precision          float64                    `json:"precision"`
	Reports            []types.SystemImpactReport `json:"reports,omitempty"`
}

// ConflictBenchmarkDetails captures cross-model conflict detection recall and false-conflict control counts.
type ConflictBenchmarkDetails struct {
	LabeledConflictPairs  int                             `json:"labeled_conflict_pairs"`
	DetectedConflictPairs int                             `json:"detected_conflict_pairs"`
	ControlPairsChecked   int                             `json:"control_pairs_checked"`
	FalseConflictPairs    int                             `json:"false_conflict_pairs"`
	Recall                float64                         `json:"recall"`
	AdvisoryLinks         []types.AdvisoryFindingRelation `json:"advisory_links,omitempty"`
}

// StaleEvidenceBenchmarkDetails captures verification rejection rates across post-citation mutations.
type StaleEvidenceBenchmarkDetails struct {
	TotalStaleCases    int      `json:"total_stale_cases"`
	RejectedStaleCases int      `json:"rejected_stale_cases"`
	RejectionRate      float64  `json:"rejection_rate"`
	ObservedStalePaths []string `json:"observed_stale_paths,omitempty"`
	RejectedFindingIDs []string `json:"rejected_finding_ids,omitempty"`
	ReplayVerifiedFail bool     `json:"replay_verified_fail"`
}

// Phase5BenchmarkReport captures full Phase 5D 12-dimension engineering quality evaluation outputs.
type Phase5BenchmarkReport struct {
	EvaluationMode    string                         `json:"evaluation_mode"`
	GeneratedAt       time.Time                      `json:"generated_at"`
	Metrics           Phase5QualityMetrics           `json:"metrics"`
	Gate              Phase5ReleaseGateDecision      `json:"gate"`
	ReplayReport      BenchmarkReport                `json:"replay_report"`
	Fixture12DMetrics ArchetypeComparison            `json:"fixture_12d_metrics"`
	PooledConfigA     ConfigRunMetrics               `json:"pooled_config_a"`
	PooledConfigB     ConfigRunMetrics               `json:"pooled_config_b"`
	PooledConfigC     ConfigRunMetrics               `json:"pooled_config_c"`
	DimensionCoverage []DimensionCoverageEntry       `json:"dimension_coverage"`
	Discovery         DiscoveryBenchmarkDetails      `json:"discovery"`
	Impact            ImpactBenchmarkDetails         `json:"impact"`
	Conflicts         ConflictBenchmarkDetails       `json:"conflicts"`
	StaleEvidence     StaleEvidenceBenchmarkDetails  `json:"stale_evidence"`
	Independent       *IndependentIntelligenceReport `json:"independent,omitempty"`
}

// IndependentTargetSpec declares one labeled ground-truth expectation in an independent project.
type IndependentTargetSpec struct {
	ID                  string   `json:"id"`
	Kind                string   `json:"kind"` // requirement_omission | functional_gap | architecture_insight
	File                string   `json:"file"`
	AllowedPerspectives []string `json:"allowed_perspectives,omitempty"`
	Keywords            []string `json:"keywords"`
}

// RecommendationOracleRule captures an independently authored usefulness and acceptance
// judgment for recommendations in an independent benchmark project.
type RecommendationOracleRule struct {
	ID                  string   `json:"id"`
	File                string   `json:"file,omitempty"` // exact relative path or trailing-slash directory prefix
	AllowedPerspectives []string `json:"allowed_perspectives,omitempty"`
	Keywords            []string `json:"keywords"`
	Useful              bool     `json:"useful"`
	Acceptable          bool     `json:"acceptable"`
	Rationale           string   `json:"rationale,omitempty"`
}

// IndependentRegressionSpec declares a live source-code regression mutation used to measure
// incremental Knowledge Graph + impact + discovery regression detection.
type IndependentRegressionSpec struct {
	ID                     string   `json:"id"`
	File                   string   `json:"file"`
	OldSnippet             string   `json:"old_snippet"`
	NewSnippet             string   `json:"new_snippet"`
	ExpectedBlastModules   []string `json:"expected_blast_modules"`
	ExpectedSignalKeywords []string `json:"expected_signal_keywords"`
}

// ExpectedServiceEdge declares an expected cross-language HTTP/RPC service dependency edge
// in an independent benchmark manifest (F-010).
type ExpectedServiceEdge struct {
	FromPath    string `json:"from_path"`
	ToPath      string `json:"to_path"`
	RoutePrefix string `json:"route_prefix,omitempty"`
}

// IndependentProjectManifest is loaded strictly from the sibling oracle directory
// (<independentDir>_oracles/<project_id>.json), never from inside the analyzer fixture tree.
type IndependentProjectManifest struct {
	ProjectID            string                      `json:"project_id"`
	Language             string                      `json:"language"`
	SourceKind           string                      `json:"source_kind,omitempty"`
	Description          string                      `json:"description"`
	LivePackages         []string                    `json:"live_packages,omitempty"`
	ControlFiles         []string                    `json:"control_files"`
	ImpactTargetFiles    []string                    `json:"impact_target_files"`
	ImpactProposal       string                      `json:"impact_proposal,omitempty"`
	ExpectedBlastModules []string                    `json:"expected_blast_modules"`
	ExpectedServiceEdges []ExpectedServiceEdge       `json:"expected_service_edges,omitempty"`
	RegressionTargetFile string                      `json:"regression_target_file,omitempty"`
	Targets              []IndependentTargetSpec     `json:"targets"`
	RecommendationOracle []RecommendationOracleRule  `json:"recommendation_oracle"`
	Regressions          []IndependentRegressionSpec `json:"regressions"`
}

// IndependentProjectResult records measured metrics for one independent real-world project.
type IndependentProjectResult struct {
	ProjectID                    string   `json:"project_id"`
	Language                     string   `json:"language"`
	SourceKind                   string   `json:"source_kind,omitempty"`
	IsLiveProductionCode         bool     `json:"is_live_production_code,omitempty"`
	IsExternalOSSSlice           bool     `json:"is_external_oss_slice,omitempty"`
	IndexedFiles                 int      `json:"indexed_files"`
	IndexedNodes                 int      `json:"indexed_nodes"`
	CodeFilesTotal               int      `json:"code_files_total,omitempty"`
	SemanticExtractorFiles       int      `json:"semantic_extractor_files,omitempty"`
	ExpectedServiceEdgesTotal    int      `json:"expected_service_edges_total,omitempty"`
	ExpectedServiceEdgesMatched  int      `json:"expected_service_edges_matched,omitempty"`
	RequirementOmissionsTotal    int      `json:"requirement_omissions_total"`
	RequirementOmissionsMatched  int      `json:"requirement_omissions_matched"`
	FunctionalGapsTotal          int      `json:"functional_gaps_total"`
	FunctionalGapsMatched        int      `json:"functional_gaps_matched"`
	ArchitectureInsightsTotal    int      `json:"architecture_insights_total"`
	ArchitectureInsightsMatched  int      `json:"architecture_insights_matched"`
	ArchitectureInsightsEmitted  int      `json:"architecture_insights_emitted"`
	ArchitectureInsightsValid    int      `json:"architecture_insights_valid"`
	ArchitectureInsightPrecision float64  `json:"architecture_insight_precision"`
	BlastRadiusTotal             int      `json:"blast_radius_total"`
	BlastRadiusMatched           int      `json:"blast_radius_matched"`
	EmittedRecommendations       int      `json:"emitted_recommendations"`
	UsefulRecommendations        int      `json:"useful_recommendations"`
	AcceptedRecommendations      int      `json:"accepted_recommendations"`
	ControlFilesTotal            int      `json:"control_files_total"`
	ControlFilesFlagged          int      `json:"control_files_flagged"`
	EvidenceRefsTotal            int      `json:"evidence_refs_total"`
	EvidenceRefsVerified         int      `json:"evidence_refs_verified"`
	RegressionsTotal             int      `json:"regressions_total"`
	RegressionsDetected          int      `json:"regressions_detected"`
	CostUSD                      float64  `json:"cost_usd"`
	LatencyMs                    int64    `json:"latency_ms"`
	SetupAndProbeLatencyMs       int64    `json:"setup_and_probe_latency_ms,omitempty"`
	ModelReasoningMode           string   `json:"model_reasoning_mode,omitempty"`
	Degraded                     bool     `json:"degraded,omitempty"`
	DegradedReason               string   `json:"degraded_reason,omitempty"`
	MissedTargetIDs              []string `json:"missed_target_ids,omitempty"`
	FlaggedControlFiles          []string `json:"flagged_control_files,omitempty"`
}

// LanguageQualitySummary breaks down benchmark metrics per language.
type LanguageQualitySummary struct {
	Language                  string  `json:"language"`
	ProjectCount              int     `json:"project_count"`
	IndexedFiles              int     `json:"indexed_files"`
	CodeFilesTotal            int     `json:"code_files_total"`
	SemanticExtractorFiles    int     `json:"semantic_extractor_files"`
	SemanticExtractorCoverage float64 `json:"semantic_extractor_coverage"`
	BlastRadiusRecall         float64 `json:"blast_radius_recall"`
	EvidenceAccuracy          float64 `json:"evidence_accuracy"`
	FalsePositiveRate         float64 `json:"false_positive_rate"`
}

// CrossLanguageQualityReport captures per-language semantic extraction coverage and explicit
// zero-denominator-safe cross-language service-edge recall (F-010).
type CrossLanguageQualityReport struct {
	ByLanguage                         map[string]LanguageQualitySummary `json:"by_language,omitempty"`
	SemanticExtractorCoverage          float64                           `json:"semantic_extractor_coverage"`
	CrossLanguageServiceEdgeApplicable bool                              `json:"cross_language_service_edge_applicable"`
	CrossLanguageServiceEdgesExpected  int                               `json:"cross_language_service_edges_expected"`
	CrossLanguageServiceEdgesMatched   int                               `json:"cross_language_service_edges_matched"`
	CrossLanguageServiceEdgeRecall     float64                           `json:"cross_language_service_edge_recall"`
}

// IndependentMetricSummary holds an aggregate metric snapshot over a set of evaluated projects.
type IndependentMetricSummary struct {
	ProjectCount                  int      `json:"project_count"`
	ProjectIDs                    []string `json:"project_ids,omitempty"`
	OmissionApplicable            bool     `json:"omission_applicable"`
	FunctionalApplicable          bool     `json:"functional_applicable"`
	ArchPrecisionApplicable       bool     `json:"arch_precision_applicable"`
	RegressionApplicable          bool     `json:"regression_applicable"`
	RequirementOmissionRecall     float64  `json:"requirement_omission_recall"`
	FunctionalCompletenessRecall  float64  `json:"functional_completeness_recall"`
	ArchitectureInsightQuality    float64  `json:"architecture_insight_quality"`
	ArchitectureInsightPrecision  float64  `json:"architecture_insight_precision"`
	BlastRadiusRecall             float64  `json:"blast_radius_recall"`
	UsefulRecommendationPrecision float64  `json:"useful_recommendation_precision"`
	FalsePositiveRate             float64  `json:"false_positive_rate"`
	EvidenceAccuracy              float64  `json:"evidence_accuracy"`
	RecommendationAcceptanceRate  float64  `json:"recommendation_acceptance_rate"`
	RegressionDetectionRate       float64  `json:"regression_detection_rate"`
	TotalCostUSD                  float64  `json:"total_cost_usd"`
	TotalLatencyMs                int64    `json:"total_latency_ms"`
}

// BenchmarkDeltaSummary records paired (ModelAssisted - StaticOnly) metric deltas computed
// strictly over PairedProjectIDs with identical projects, inputs, and oracle rules (F-010).
type BenchmarkDeltaSummary struct {
	PairedProjectCount                 int     `json:"paired_project_count"`
	RequirementOmissionRecallDelta     float64 `json:"requirement_omission_recall_delta"`
	FunctionalCompletenessRecallDelta  float64 `json:"functional_completeness_recall_delta"`
	ArchitectureInsightQualityDelta    float64 `json:"architecture_insight_quality_delta"`
	UsefulRecommendationPrecisionDelta float64 `json:"useful_recommendation_precision_delta"`
	FalsePositiveRateDelta             float64 `json:"false_positive_rate_delta"`
	EvidenceAccuracyDelta              float64 `json:"evidence_accuracy_delta"`
	RecommendationAcceptanceDelta      float64 `json:"recommendation_acceptance_delta"`
	AdditionalCostUSD                  float64 `json:"additional_cost_usd"`
	AdditionalLatencyMs                int64   `json:"additional_latency_ms"`
}

// ModelAssistedBenchmarkReport records live model-assisted benchmark execution separately from
// StaticOnly baselines, never fabricating metrics when offline or budget-capped (F-008, F-010).
type ModelAssistedBenchmarkReport struct {
	Executed                   bool                       `json:"executed"`
	SkipReason                 string                     `json:"skip_reason,omitempty"`
	BudgetCapUSD               float64                    `json:"budget_cap_usd,omitempty"`
	StopReason                 string                     `json:"stop_reason,omitempty"`
	BoundViolated              bool                       `json:"bound_violated,omitempty"`
	BoundViolationReason       string                     `json:"bound_violation_reason,omitempty"`
	RegressionPairedApplicable bool                       `json:"regression_paired_applicable"`
	RegressionPairedNote       string                     `json:"regression_paired_note,omitempty"`
	PairedProjectIDs           []string                   `json:"paired_project_ids,omitempty"`
	SkippedProjectIDs          []string                   `json:"skipped_project_ids,omitempty"`
	DegradedProjectIDs         []string                   `json:"degraded_project_ids,omitempty"`
	ProjectDiagnostics         map[string]string          `json:"project_diagnostics,omitempty"`
	Warnings                   []string                   `json:"warnings,omitempty"`
	Projects                   []IndependentProjectResult `json:"projects,omitempty"`
	StaticPaired               *IndependentMetricSummary  `json:"static_paired,omitempty"`
	ModelPaired                *IndependentMetricSummary  `json:"model_paired,omitempty"`
	DeltaSummary               *BenchmarkDeltaSummary     `json:"delta_summary,omitempty"`
	TotalCostUSD               float64                    `json:"total_cost_usd"`
	UncertainCostUSD           float64                    `json:"uncertain_cost_usd,omitempty"`
	TotalLatencyMs             int64                      `json:"total_latency_ms"`
}

// HumanEvaluationReport explicitly discloses whether independent human-evaluated
// engineering-intelligence assessment has been conducted (never implied by automated suites).
type HumanEvaluationReport struct {
	Executed         bool     `json:"executed"`
	Status           string   `json:"status"` // e.g. "not_conducted"
	RubricDimensions []string `json:"rubric_dimensions,omitempty"`
	Disclaimer       string   `json:"disclaimer,omitempty"`
}

// IndependentIntelligenceReport aggregates engineering intelligence metrics across
// independent multi-language projects, external OSS slices, and live production codebase packages.
type IndependentIntelligenceReport struct {
	EvaluationMode                string                        `json:"evaluation_mode"`
	GeneratedAt                   time.Time                     `json:"generated_at"`
	Projects                      []IndependentProjectResult    `json:"projects"`
	RequirementOmissionRecall     float64                       `json:"requirement_omission_recall"`
	FunctionalCompletenessRecall  float64                       `json:"functional_completeness_recall"`
	ArchitectureInsightQuality    float64                       `json:"architecture_insight_quality"`
	ArchitectureInsightPrecision  float64                       `json:"architecture_insight_precision"`
	BlastRadiusRecall             float64                       `json:"blast_radius_recall"`
	UsefulRecommendationPrecision float64                       `json:"useful_recommendation_precision"`
	FalsePositiveRate             float64                       `json:"false_positive_rate"`
	EvidenceAccuracy              float64                       `json:"evidence_accuracy"`
	RecommendationAcceptanceRate  float64                       `json:"recommendation_acceptance_rate"`
	RegressionDetectionRate       float64                       `json:"regression_detection_rate"`
	TotalCostUSD                  float64                       `json:"total_cost_usd"`
	TotalLatencyMs                int64                         `json:"total_latency_ms"`
	CrossLanguageQuality          *CrossLanguageQualityReport   `json:"cross_language_quality,omitempty"`
	StaticOnly                    *IndependentMetricSummary     `json:"static_only,omitempty"`
	CuratedFixtures               *IndependentMetricSummary     `json:"curated_fixtures,omitempty"`
	ExternalRepos                 *IndependentMetricSummary     `json:"external_repos,omitempty"`
	LiveInternalRepos             *IndependentMetricSummary     `json:"live_internal_repos,omitempty"`
	ModelAssisted                 *ModelAssistedBenchmarkReport `json:"model_assisted,omitempty"`
	HumanEvaluation               *HumanEvaluationReport        `json:"human_evaluation,omitempty"`
	GateCoverage                  string                        `json:"gate_coverage,omitempty"`
	Limitations                   []string                      `json:"limitations,omitempty"`
}
