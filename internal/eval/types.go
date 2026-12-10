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
	Kind                string   `json:"kind"`                   // requirement_omission | functional_gap | architecture_insight
	TargetClass         string   `json:"target_class,omitempty"` // explicit | implicit
	File                string   `json:"file"`
	AllowedPerspectives []string `json:"allowed_perspectives,omitempty"`
	Keywords            []string `json:"keywords"`
}

// EvaluatedFindingItem records one concrete discovery/intelligence item evaluated during a benchmark
// run so human-eval packet export can present authentic anonymized findings and evidence citations.
type EvaluatedFindingItem struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Perspective    string   `json:"perspective"`
	Classification string   `json:"classification,omitempty"`
	EpistemicTier  string   `json:"epistemic_tier,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
	Useful         bool     `json:"useful"`
	Acceptable     bool     `json:"acceptable"`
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
	UpstreamRepo         string                      `json:"upstream_repo,omitempty"`
	UpstreamCommit       string                      `json:"upstream_commit,omitempty"`
	License              string                      `json:"license,omitempty"`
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
	ProjectID                    string                 `json:"project_id"`
	Language                     string                 `json:"language"`
	SourceKind                   string                 `json:"source_kind,omitempty"`
	UpstreamRepo                 string                 `json:"upstream_repo,omitempty"`
	UpstreamCommit               string                 `json:"upstream_commit,omitempty"`
	License                      string                 `json:"license,omitempty"`
	IsLiveProductionCode         bool                   `json:"is_live_production_code,omitempty"`
	IsExternalOSSSlice           bool                   `json:"is_external_oss_slice,omitempty"`
	IndexedFiles                 int                    `json:"indexed_files"`
	IndexedNodes                 int                    `json:"indexed_nodes"`
	CodeFilesTotal               int                    `json:"code_files_total,omitempty"`
	SemanticExtractorFiles       int                    `json:"semantic_extractor_files,omitempty"`
	ExpectedServiceEdgesTotal    int                    `json:"expected_service_edges_total,omitempty"`
	ExpectedServiceEdgesMatched  int                    `json:"expected_service_edges_matched,omitempty"`
	RequirementOmissionsTotal    int                    `json:"requirement_omissions_total"`
	RequirementOmissionsMatched  int                    `json:"requirement_omissions_matched"`
	FunctionalGapsTotal          int                    `json:"functional_gaps_total"`
	FunctionalGapsMatched        int                    `json:"functional_gaps_matched"`
	ImplicitGapsTotal            int                    `json:"implicit_gaps_total"`
	ImplicitGapsMatched          int                    `json:"implicit_gaps_matched"`
	ArchitectureInsightsTotal    int                    `json:"architecture_insights_total"`
	ArchitectureInsightsMatched  int                    `json:"architecture_insights_matched"`
	ArchitectureInsightsEmitted  int                    `json:"architecture_insights_emitted"`
	ArchitectureInsightsValid    int                    `json:"architecture_insights_valid"`
	ArchitectureInsightPrecision float64                `json:"architecture_insight_precision"`
	BlastRadiusTotal             int                    `json:"blast_radius_total"`
	BlastRadiusMatched           int                    `json:"blast_radius_matched"`
	BlastRadiusEmitted           int                    `json:"blast_radius_emitted"`
	EmittedRecommendations       int                    `json:"emitted_recommendations"`
	UsefulRecommendations        int                    `json:"useful_recommendations"`
	AcceptedRecommendations      int                    `json:"accepted_recommendations"`
	FindingLevelFPCount          int                    `json:"finding_level_fp_count"`
	FindingLevelFNCount          int                    `json:"finding_level_fn_count"`
	ControlFilesTotal            int                    `json:"control_files_total"`
	ControlFilesFlagged          int                    `json:"control_files_flagged"`
	EvidenceRefsTotal            int                    `json:"evidence_refs_total"`
	EvidenceRefsVerified         int                    `json:"evidence_refs_verified"`
	RegressionsTotal             int                    `json:"regressions_total"`
	RegressionsDetected          int                    `json:"regressions_detected"`
	CostUSD                      float64                `json:"cost_usd"`
	LatencyMs                    int64                  `json:"latency_ms"`
	SetupAndProbeLatencyMs       int64                  `json:"setup_and_probe_latency_ms,omitempty"`
	ModelReasoningMode           string                 `json:"model_reasoning_mode,omitempty"`
	ModelContributorsCount       int                    `json:"model_contributors_count,omitempty"`
	EffectiveModelFamilies       []string               `json:"effective_model_families,omitempty"`
	ConsensusDisagreementCount   int                    `json:"consensus_disagreement_count,omitempty"`
	Degraded                     bool                   `json:"degraded,omitempty"`
	DegradedReason               string                 `json:"degraded_reason,omitempty"`
	MissedTargetIDs              []string               `json:"missed_target_ids,omitempty"`
	FlaggedControlFiles          []string               `json:"flagged_control_files,omitempty"`
	EmittedFindings              []EvaluatedFindingItem `json:"emitted_findings,omitempty"`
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
	ProjectCount                   int      `json:"project_count"`
	ProjectIDs                     []string `json:"project_ids,omitempty"`
	OmissionApplicable             bool     `json:"omission_applicable"`
	FunctionalApplicable           bool     `json:"functional_applicable"`
	ImplicitGapApplicable          bool     `json:"implicit_gap_applicable"`
	ArchPrecisionApplicable        bool     `json:"arch_precision_applicable"`
	BlastRadiusPrecisionApplicable bool     `json:"blast_radius_precision_applicable"`
	RegressionApplicable           bool     `json:"regression_applicable"`
	CostPerUsefulApplicable        bool     `json:"cost_per_useful_applicable"`
	RequirementOmissionRecall      float64  `json:"requirement_omission_recall"`
	FunctionalCompletenessRecall   float64  `json:"functional_completeness_recall"`
	ImplicitGapRecall              float64  `json:"implicit_gap_recall"`
	ArchitectureInsightQuality     float64  `json:"architecture_insight_quality"`
	ArchitectureInsightPrecision   float64  `json:"architecture_insight_precision"`
	BlastRadiusRecall              float64  `json:"blast_radius_recall"`
	BlastRadiusPrecision           float64  `json:"blast_radius_precision"`
	UsefulRecommendationPrecision  float64  `json:"useful_recommendation_precision"`
	FalsePositiveRate              float64  `json:"false_positive_rate"`
	EvidenceAccuracy               float64  `json:"evidence_accuracy"`
	RecommendationAcceptanceRate   float64  `json:"recommendation_acceptance_rate"`
	RegressionDetectionRate        float64  `json:"regression_detection_rate"`
	FindingLevelFPCount            int      `json:"finding_level_fp_count"`
	FindingLevelFNCount            int      `json:"finding_level_fn_count"`
	CostPerUsefulRecommendation    float64  `json:"cost_per_useful_recommendation"`
	TotalCostUSD                   float64  `json:"total_cost_usd"`
	TotalLatencyMs                 int64    `json:"total_latency_ms"`
}

// BenchmarkDeltaSummary records paired (ComparisonArm - BaselineArm) metric deltas computed
// strictly over qualified paired project intersections with identical inputs and oracle rules (F-008, F-010).
type BenchmarkDeltaSummary struct {
	PairedProjectCount                 int     `json:"paired_project_count"`
	RequirementOmissionRecallDelta     float64 `json:"requirement_omission_recall_delta"`
	FunctionalCompletenessRecallDelta  float64 `json:"functional_completeness_recall_delta"`
	ImplicitGapRecallDelta             float64 `json:"implicit_gap_recall_delta"`
	ArchitectureInsightQualityDelta    float64 `json:"architecture_insight_quality_delta"`
	BlastRadiusPrecisionDelta          float64 `json:"blast_radius_precision_delta"`
	UsefulRecommendationPrecisionDelta float64 `json:"useful_recommendation_precision_delta"`
	FalsePositiveRateDelta             float64 `json:"false_positive_rate_delta"`
	EvidenceAccuracyDelta              float64 `json:"evidence_accuracy_delta"`
	RecommendationAcceptanceDelta      float64 `json:"recommendation_acceptance_delta"`
	UniqueFindingsOverSingle           int     `json:"unique_findings_over_single,omitempty"`
	ConsensusDisagreementCount         int     `json:"consensus_disagreement_count,omitempty"`
	AdditionalCostUSD                  float64 `json:"additional_cost_usd"`
	AdditionalLatencyMs                int64   `json:"additional_latency_ms"`
	CostPerUsefulRecDelta              float64 `json:"cost_per_useful_rec_delta"`
}

// ArmBenchmarkSummary captures one experimental arm (static_only, single_model, or multi_model)
// with strict qualification tracking and zero silent pooling of degraded runs.
type ArmBenchmarkSummary struct {
	Arm                    string                     `json:"arm"` // static_only | single_model | multi_model
	Executed               bool                       `json:"executed"`
	SkipReason             string                     `json:"skip_reason,omitempty"`
	ReasoningDepth         string                     `json:"reasoning_depth,omitempty"`
	MaxModelCalls          int                        `json:"max_model_calls,omitempty"`
	ExercisedAction        string                     `json:"exercised_action,omitempty"`
	QualifiedProjectIDs    []string                   `json:"qualified_project_ids,omitempty"`
	DisqualifiedProjectIDs []string                   `json:"disqualified_project_ids,omitempty"`
	SkippedProjectIDs      []string                   `json:"skipped_project_ids,omitempty"`
	Projects               []IndependentProjectResult `json:"projects,omitempty"`
	Summary                *IndependentMetricSummary  `json:"summary,omitempty"`
	TotalCostUSD           float64                    `json:"total_cost_usd"`
	TotalLatencyMs         int64                      `json:"total_latency_ms"`
}

// IncompleteArmProject records a project attempt that degraded or failed qualification criteria
// (e.g., MultiModel fell back to 1 contributor or same-family models) instead of pooling it.
type IncompleteArmProject struct {
	ProjectID        string   `json:"project_id"`
	Arm              string   `json:"arm"` // single_model | multi_model
	Reason           string   `json:"reason"`
	Mode             string   `json:"mode,omitempty"`
	Contributors     int      `json:"contributors"`
	DistinctFamilies []string `json:"distinct_families,omitempty"`
	Degraded         bool     `json:"degraded"`
	DegradedReason   string   `json:"degraded_reason,omitempty"`
}

// ModelAssistedBenchmarkReport records live model-assisted benchmark execution across separated
// SingleModel and MultiModel arms vs StaticOnly baselines, never fabricating or pooling degraded runs (F-008, F-010).
type ModelAssistedBenchmarkReport struct {
	Executed                   bool                       `json:"executed"`
	SkipReason                 string                     `json:"skip_reason,omitempty"`
	ExercisedAction            string                     `json:"exercised_action,omitempty"`
	BudgetCapUSD               float64                    `json:"budget_cap_usd,omitempty"`
	StopReason                 string                     `json:"stop_reason,omitempty"`
	BoundViolated              bool                       `json:"bound_violated,omitempty"`
	BoundViolationReason       string                     `json:"bound_violation_reason,omitempty"`
	RegressionPairedApplicable bool                       `json:"regression_paired_applicable"`
	RegressionPairedNote       string                     `json:"regression_paired_note,omitempty"`
	PairedProjectIDs           []string                   `json:"paired_project_ids,omitempty"`
	QualifiedSingleProjectIDs  []string                   `json:"qualified_single_project_ids,omitempty"`
	QualifiedMultiProjectIDs   []string                   `json:"qualified_multi_project_ids,omitempty"`
	IncompleteArmProjects      []IncompleteArmProject     `json:"incomplete_arm_projects,omitempty"`
	SkippedProjectIDs          []string                   `json:"skipped_project_ids,omitempty"`
	DegradedProjectIDs         []string                   `json:"degraded_project_ids,omitempty"`
	ProjectDiagnostics         map[string]string          `json:"project_diagnostics,omitempty"`
	Warnings                   []string                   `json:"warnings,omitempty"`
	Projects                   []IndependentProjectResult `json:"projects,omitempty"`
	SingleModel                *ArmBenchmarkSummary       `json:"single_model,omitempty"`
	MultiModel                 *ArmBenchmarkSummary       `json:"multi_model,omitempty"`
	StaticPaired               *IndependentMetricSummary  `json:"static_paired,omitempty"`
	ModelPaired                *IndependentMetricSummary  `json:"model_paired,omitempty"`
	DeltaSummary               *BenchmarkDeltaSummary     `json:"delta_summary,omitempty"`
	SingleVsStatic             *BenchmarkDeltaSummary     `json:"single_vs_static,omitempty"`
	MultiVsStatic              *BenchmarkDeltaSummary     `json:"multi_vs_static,omitempty"`
	MultiVsSingle              *BenchmarkDeltaSummary     `json:"multi_vs_single,omitempty"`
	TotalCostUSD               float64                    `json:"total_cost_usd"`
	UncertainCostUSD           float64                    `json:"uncertain_cost_usd,omitempty"`
	TotalLatencyMs             int64                      `json:"total_latency_ms"`
}

// WorkflowExpectedGap declares one deterministic ground-truth gap item in a workflow accuracy case.
type WorkflowExpectedGap struct {
	OracleID           string                        `json:"oracle_id"`
	Kind               types.BusinessWorkflowGapKind `json:"kind"`
	PathSubstring      string                        `json:"path_substring,omitempty"`
	TitleKeywords      []string                      `json:"title_keywords,omitempty"`
	MaskedPositive     bool                          `json:"masked_positive,omitempty"`
	ForbiddenEpistemic []types.EpistemicTier         `json:"forbidden_epistemic,omitempty"`
}

// WorkflowAbstentionExpectation declares a scoped abstention assertion verifying both that
// DetectorKind recorded an abstention (with optional ExpectedReason substring match) AND that
// no gap of DetectorKind was emitted matching the (Path / Entity / Workflow) scope.
type WorkflowAbstentionExpectation struct {
	DetectorKind   string `json:"detector_kind"`
	Path           string `json:"path,omitempty"`
	Entity         string `json:"entity,omitempty"`
	Workflow       string `json:"workflow,omitempty"`
	ExpectedReason string `json:"expected_reason,omitempty"`
}

// WorkflowOracleCase declares one standalone multi-language test case or external OSS slice
// check evaluated by RunBusinessWorkflowAccuracyBenchmark.
type WorkflowOracleCase struct {
	CaseID                string                          `json:"case_id"`
	Language              string                          `json:"language"` // go | typescript | python | polyglot
	PatternTag            string                          `json:"pattern_tag,omitempty"`
	Title                 string                          `json:"title"`
	Kind                  string                          `json:"kind"`          // positive | negative_control | abstention_boundary
	SourceCohort          string                          `json:"source_cohort"` // benchmark_suite | external_oss_slice
	ProjectID             string                          `json:"project_id,omitempty"`
	Files                 map[string]string               `json:"files,omitempty"`
	DenyGlobs             []string                        `json:"deny_globs,omitempty"`
	ExpectedGaps          []WorkflowExpectedGap           `json:"expected_gaps,omitempty"`
	NegativeKinds         []types.BusinessWorkflowGapKind `json:"negative_kinds,omitempty"`
	ExpectAbstentionKinds []types.BusinessWorkflowGapKind `json:"expect_abstention_kinds,omitempty"`
	ExpectAbstentions     []WorkflowAbstentionExpectation `json:"expect_abstentions,omitempty"`
}

// WorkflowMatchedGap records one 1-to-1 matched gap between AnalyzeBusinessWorkflows output and an oracle item.
type WorkflowMatchedGap struct {
	MatchedOracleID string                        `json:"matched_oracle_id"`
	GapID           string                        `json:"gap_id"`
	Kind            types.BusinessWorkflowGapKind `json:"kind"`
	EpistemicTier   types.EpistemicTier           `json:"epistemic_tier"`
	EvidenceRefs    []string                      `json:"evidence_refs,omitempty"`
}

// WorkflowCaseResult records per-case TP/FP/FN/Abstention evaluation over 1-to-1 oracle matching.
type WorkflowCaseResult struct {
	CaseID                        string               `json:"case_id"`
	Language                      string               `json:"language"`
	PatternTag                    string               `json:"pattern_tag,omitempty"`
	Kind                          string               `json:"kind"`
	SourceCohort                  string               `json:"source_cohort"`
	AbstainedDetectors            []string             `json:"abstained_detectors,omitempty"`
	EmittedGaps                   int                  `json:"emitted_gaps"`
	TP                            int                  `json:"tp"`
	FP                            int                  `json:"fp"`
	FN                            int                  `json:"fn"`
	AbstentionCount               int                  `json:"abstention_count"`
	AbstentionAssertionsTotal     int                  `json:"abstention_assertions_total,omitempty"`
	AbstentionAssertionsPassed    int                  `json:"abstention_assertions_passed,omitempty"`
	ScopedSuppressedGapViolations int                  `json:"scoped_suppressed_gap_violations,omitempty"`
	AbstentionFailures            []string             `json:"abstention_failures,omitempty"`
	Matches                       []WorkflowMatchedGap `json:"matches,omitempty"`
}

// LanguageAccuracyMetrics reports per-language precision, recall, FP/FN rates, scoped abstention
// enforcement, and absence epistemic bounds across go, typescript, python, and polyglot cohorts.
type LanguageAccuracyMetrics struct {
	Language                      string  `json:"language"`
	TotalCases                    int     `json:"total_cases"`
	PositivesTotal                int     `json:"positives_total"`
	PositivesEvaluated            int     `json:"positives_evaluated"`
	NegativesTotal                int     `json:"negatives_total"`
	TP                            int     `json:"tp"`
	FP                            int     `json:"fp"`
	FN                            int     `json:"fn"`
	AbstentionCount               int     `json:"abstention_count"`
	AbstentionAssertionsTotal     int     `json:"abstention_assertions_total"`
	AbstentionAssertionsPassed    int     `json:"abstention_assertions_passed"`
	ScopedSuppressedGapViolations int     `json:"scoped_suppressed_gap_violations"`
	AbsenceConfirmedViolations    int     `json:"absence_confirmed_violations"`
	PrecisionApplicable           bool    `json:"precision_applicable"`
	RecallApplicable              bool    `json:"recall_applicable"`
	RecallAllApplicable           bool    `json:"recall_all_applicable"`
	RecallEvaluatedApplicable     bool    `json:"recall_evaluated_applicable"`
	FPRateApplicable              bool    `json:"fp_rate_applicable"`
	FNRateApplicable              bool    `json:"fn_rate_applicable"`
	Precision                     float64 `json:"precision"`
	RecallOverAllPositives        float64 `json:"recall_over_all_positives"`
	RecallOverEvaluatedPositives  float64 `json:"recall_over_evaluated_positives"`
	FalsePositiveRate             float64 `json:"false_positive_rate"`
	FalseNegativeRate             float64 `json:"false_negative_rate"`
	AbstentionRate                float64 `json:"abstention_rate"`
}

// DetectorAccuracyMetrics reports FP/FN precision/recall and epistemic bounds for one gap detector.
type DetectorAccuracyMetrics struct {
	Kind                         types.BusinessWorkflowGapKind `json:"kind"`
	PositivesTotal               int                           `json:"positives_total"`
	PositivesEvaluated           int                           `json:"positives_evaluated"`
	NegativesTotal               int                           `json:"negatives_total"`
	TP                           int                           `json:"tp"`
	FP                           int                           `json:"fp"`
	FN                           int                           `json:"fn"`
	AbstentionCount              int                           `json:"abstention_count"`
	PrecisionApplicable          bool                          `json:"precision_applicable"`
	RecallAllApplicable          bool                          `json:"recall_all_applicable"`
	RecallEvaluatedApplicable    bool                          `json:"recall_evaluated_applicable"`
	FPRApplicable                bool                          `json:"fpr_applicable"`
	Precision                    float64                       `json:"precision"`
	RecallOverAllPositives       float64                       `json:"recall_over_all_positives"`
	RecallOverEvaluatedPositives float64                       `json:"recall_over_evaluated_positives"`
	FalsePositiveRate            float64                       `json:"false_positive_rate"`
	FalseNegativeRate            float64                       `json:"false_negative_rate"`
	AbstentionRate               float64                       `json:"abstention_rate"`
	AbsenceConfirmedViolations   int                           `json:"absence_confirmed_violations"`
}

// WorkflowAccuracyAggregate aggregates workflow gap accuracy across all 7 detectors and cases.
type WorkflowAccuracyAggregate struct {
	TotalCases                    int     `json:"total_cases"`
	ExternalOSSSlicesEvaluated    int     `json:"external_oss_slices_evaluated"`
	PositivesTotal                int     `json:"positives_total"`
	PositivesEvaluated            int     `json:"positives_evaluated"`
	NegativesTotal                int     `json:"negatives_total"`
	TP                            int     `json:"tp"`
	FP                            int     `json:"fp"`
	FN                            int     `json:"fn"`
	AbstentionCount               int     `json:"abstention_count"`
	PrecisionApplicable           bool    `json:"precision_applicable"`
	RecallAllApplicable           bool    `json:"recall_all_applicable"`
	RecallEvaluatedApplicable     bool    `json:"recall_evaluated_applicable"`
	FPRApplicable                 bool    `json:"fpr_applicable"`
	Precision                     float64 `json:"precision"`
	RecallOverAllPositives        float64 `json:"recall_over_all_positives"`
	RecallOverEvaluatedPositives  float64 `json:"recall_over_evaluated_positives"`
	FalsePositiveRate             float64 `json:"false_positive_rate"`
	FalseNegativeRate             float64 `json:"false_negative_rate"`
	AbstentionRate                float64 `json:"abstention_rate"`
	AbsenceConfirmedViolations    int     `json:"absence_confirmed_violations"`
	AbstentionAssertionsTotal     int     `json:"abstention_assertions_total"`
	AbstentionAssertionsPassed    int     `json:"abstention_assertions_passed"`
	ScopedSuppressedGapViolations int     `json:"scoped_suppressed_gap_violations"`
}

// BusinessWorkflowAccuracyReport summarizes precision, recall, abstentions, and absence epistemic safety across all 7 workflow detectors and 4 language cohorts.
type BusinessWorkflowAccuracyReport struct {
	GeneratedAt                   time.Time                          `json:"generated_at"`
	Aggregate                     WorkflowAccuracyAggregate          `json:"aggregate"`
	ByDetector                    map[string]DetectorAccuracyMetrics `json:"by_detector"`
	ByLanguage                    map[string]LanguageAccuracyMetrics `json:"by_language,omitempty"`
	AbstentionAssertionsTotal     int                                `json:"abstention_assertions_total"`
	AbstentionAssertionsPassed    int                                `json:"abstention_assertions_passed"`
	ScopedSuppressedGapViolations int                                `json:"scoped_suppressed_gap_violations"`
	Cases                         []WorkflowCaseResult               `json:"cases"`
	ExternalOSSSliceIDs           []string                           `json:"external_oss_slice_ids,omitempty"`
}

// WorkflowAccuracyReport aliases BusinessWorkflowAccuracyReport for ergonomic Phase 9 callers.
type WorkflowAccuracyReport = BusinessWorkflowAccuracyReport

// CodingTaskCaseResult records real orchestrator lifecycle verification over one isolated Go task.
type CodingTaskCaseResult struct {
	TaskID                      string   `json:"task_id"`
	OrchestratorTaskID          string   `json:"orchestrator_task_id,omitempty"`
	Role                        string   `json:"role"` // positive_minimal_fix | negative_regressive_control
	FinalTaskStatus             string   `json:"final_task_status"`
	Verified                    bool     `json:"verified"`
	RejectedAsExpected          bool     `json:"rejected_as_expected,omitempty"`
	MilestonesCompleted         int      `json:"milestones_completed"`
	MilestonesTotal             int      `json:"milestones_total"`
	CodeModified                bool     `json:"code_modified"`
	TestsPassed                 bool     `json:"tests_passed"`
	IndependentReviewPassed     bool     `json:"independent_review_passed"`
	TestsBeforePassed           int      `json:"tests_before_passed"`
	TestsBeforeFailed           int      `json:"tests_before_failed"`
	TestsAfterPassed            int      `json:"tests_after_passed"`
	TestsAfterFailed            int      `json:"tests_after_failed"`
	TestPassDelta               int      `json:"test_pass_delta"`
	ChangedLines                int      `json:"changed_lines"`
	TargetMaxLines              int      `json:"target_max_lines"`
	PatchMinimalityScore        float64  `json:"patch_minimality_score"`
	Regressed                   bool     `json:"regressed"`
	TestsStatus                 string   `json:"tests_status,omitempty"`
	MaterializedCommandExecuted bool     `json:"materialized_command_executed,omitempty"`
	MaterializedCommandExitCode int      `json:"materialized_command_exit_code"`
	ProofKindsObserved          []string `json:"proof_kinds_observed,omitempty"`
	VerifyError                 string   `json:"verify_error,omitempty"`
}

// CodingTaskQualityReport captures grounded real verify_tasks + go test lifecycle quality separately from synthetic replay.
type CodingTaskQualityReport struct {
	EvaluationMode            string                 `json:"evaluation_mode"`
	GeneratedAt               time.Time              `json:"generated_at"`
	ScriptedReviewerOffline   bool                   `json:"scripted_reviewer_offline"`
	DisclosureNote            string                 `json:"disclosure_note,omitempty"`
	TasksEvaluated            int                    `json:"tasks_evaluated"`
	PositiveTasksTotal        int                    `json:"positive_tasks_total"`
	TasksVerified             int                    `json:"tasks_verified"`
	MilestoneCompletenessRate float64                `json:"milestone_completeness_rate"`
	TestPassDelta             int                    `json:"test_pass_delta"`
	PatchMinimalityScore      float64                `json:"patch_minimality_score"`
	PostFixRegressionRate     float64                `json:"post_fix_regression_rate"`
	NegativeControlCaught     bool                   `json:"negative_control_caught"`
	TotalLatencyMs            int64                  `json:"total_latency_ms"`
	Tasks                     []CodingTaskCaseResult `json:"tasks"`
}

// HumanEvalPacketSchemaVersion pins the blind review packet and human submission schema version.
const HumanEvalPacketSchemaVersion = "human_eval_v1"

// HumanEvalAttestationSchemaVersion pins the operator intake attestation manifest schema version.
const HumanEvalAttestationSchemaVersion = "human_eval_attestation_v1"

// HumanEvalExportManifestSchemaVersion pins the trusted export-time bundle manifest schema version.
const HumanEvalExportManifestSchemaVersion = "human_eval_export_manifest_v1"

// HumanEvalOperatorReceiptSchemaVersion pins the trusted external operator attestation receipt schema version.
const HumanEvalOperatorReceiptSchemaVersion = "human_eval_operator_receipt_v1"

// HumanEvalProvenanceModeOperatorAttested identifies unblinded human evaluation reports backed by
// an explicit operator attestation and trusted external operator receipt bound by SHA-256 to the
// exported bundle manifest, sealed arm map, and every scored submission file.
const HumanEvalProvenanceModeOperatorAttested = "operator_attested_human_intake"

// HumanEvalFindingItem holds one anonymized finding/recommendation inside a blind review packet.
type HumanEvalFindingItem struct {
	ItemIndex      int      `json:"item_index"`
	ItemRef        string   `json:"item_ref"`
	Title          string   `json:"title"`
	Perspective    string   `json:"perspective"`
	Summary        string   `json:"summary,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
}

// HumanEvalArmPayload contains anonymized outputs for one blinded experimental arm in a packet.
type HumanEvalArmPayload struct {
	BlindArmID string                 `json:"blind_arm_id"` // arm_a | arm_b | arm_c
	Items      []HumanEvalFindingItem `json:"items"`
}

// HumanEvalPacket represents one integrity-sealed blind human engineer review packet for a project.
type HumanEvalPacket struct {
	SchemaVersion          string                `json:"schema_version"`
	PacketID               string                `json:"packet_id"`
	PacketSHA256           string                `json:"packet_sha256"`
	ArmMapCommitmentSHA256 string                `json:"arm_map_commitment_sha256"`
	ProjectID              string                `json:"project_id"`
	Language               string                `json:"language"`
	Cohort                 string                `json:"cohort"` // curated_fixtures | external_repos | live_internal_repos
	Arms                   []HumanEvalArmPayload `json:"arms"`
}

// HumanEvalKeyMap seals the mapping from blind arm labels back to true experimental arms in sealed/arm_key_map.json.
type HumanEvalKeyMap struct {
	SchemaVersion    string                       `json:"schema_version"`
	BundleID         string                       `json:"bundle_id,omitempty"`
	GeneratedAt      time.Time                    `json:"generated_at"`
	Packets          map[string]map[string]string `json:"packets"`                     // packet_id -> blind_arm_id -> true_arm (static_only | single_model | multi_model)
	CommitmentNonces map[string]string            `json:"commitment_nonces,omitempty"` // packet_id -> random hex nonce bound to packet.arm_map_commitment_sha256
}

// HumanEvalExportPacketRecord binds one exported packet's identity and canonical SHA-256 digest.
type HumanEvalExportPacketRecord struct {
	PacketID     string `json:"packet_id"`
	CaseID       string `json:"case_id"`
	PacketSHA256 string `json:"packet_sha256"`
}

// HumanEvalExportManifest is persisted at export time under the trusted operator state root
// (<trusted-root>/human_eval_manifests/<bundle_id>.export.json) so post-export mutation or removal
// of any exported packet (including unrated packets) or sealed key map fails closed.
type HumanEvalExportManifest struct {
	SchemaVersion   string                        `json:"schema_version"`
	BundleID        string                        `json:"bundle_id"`
	ExportedAt      string                        `json:"exported_at"`
	PacketCount     int                           `json:"packet_count"`
	Packets         []HumanEvalExportPacketRecord `json:"packets"`
	SealedMapSHA256 string                        `json:"sealed_map_sha256"`
	ManifestSHA256  string                        `json:"manifest_sha256"`
}

// HumanEvalSubmissionDigestRecord binds one attested submission filename to its exact SHA-256 digest.
type HumanEvalSubmissionDigestRecord struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// HumanEvalOperatorReceipt is persisted at interactive operator attestation time under the trusted
// operator state root (<trusted-root>/human_eval_receipts/<bundle_id>.receipt.json).
type HumanEvalOperatorReceipt struct {
	SchemaVersion      string                            `json:"schema_version"`
	BundleID           string                            `json:"bundle_id"`
	ManifestSHA256     string                            `json:"manifest_sha256"`
	SealedMapSHA256    string                            `json:"sealed_map_sha256"`
	PacketCount        int                               `json:"packet_count"`
	Packets            []HumanEvalExportPacketRecord     `json:"packets"`
	SubmissionDigests  []HumanEvalSubmissionDigestRecord `json:"submission_digests"`
	EnrolledEvaluators []string                          `json:"enrolled_evaluators,omitempty"`
	Operator           string                            `json:"operator"`
	AttestedAt         string                            `json:"attested_at"`
	Notes              string                            `json:"notes,omitempty"`
	ReceiptSHA256      string                            `json:"receipt_sha256"`
}

// HumanEvalOperatorAttestation records an explicit operator attestation binding the exact
// SHA-256 digest of every submission file in submissions/ (and optional enrolled evaluator roster).
type HumanEvalOperatorAttestation struct {
	SchemaVersion         string            `json:"schema_version"`
	BundleID              string            `json:"bundle_id,omitempty"`
	ManifestSHA256        string            `json:"manifest_sha256,omitempty"`
	ReceiptSHA256         string            `json:"receipt_sha256,omitempty"`
	AttestedBy            string            `json:"attested_by"`
	AttestedAt            string            `json:"attested_at"` // RFC3339 timestamp
	SubmissionFilesSHA256 map[string]string `json:"submission_files_sha256"`
	EnrolledEvaluators    []string          `json:"enrolled_evaluators,omitempty"`
	Notes                 string            `json:"notes,omitempty"`
}

// HumanEvalExportSummary summarizes files exported by ExportHumanEvalBlindPackets.
type HumanEvalExportSummary struct {
	SchemaVersion          string   `json:"schema_version"`
	BundleID               string   `json:"bundle_id,omitempty"`
	OutDir                 string   `json:"out_dir"`
	PacketsExported        int      `json:"packets_exported"`
	ArmsIncluded           []string `json:"arms_included"`
	KeyMapPath             string   `json:"key_map_path"`
	SubmissionTemplatePath string   `json:"submission_template_path"`
	ExportManifestPath     string   `json:"export_manifest_path,omitempty"`
}

// HumanEvalItemRating holds one engineer's binary/structured judgment on a single packet item.
type HumanEvalItemRating struct {
	ItemRef       string `json:"item_ref"`
	Verdict       string `json:"verdict"` // valid_useful | valid_low_value | false_positive | duplicate | ungrounded | out_of_scope
	Useful        bool   `json:"useful"`
	Actionable    bool   `json:"actionable"`
	EvidenceValid bool   `json:"evidence_valid"`
	FalsePositive bool   `json:"false_positive"`
	Accepted      *bool  `json:"accepted,omitempty"` // Explicit per-item developer acceptance observation (nil = not recorded)
	Notes         string `json:"notes,omitempty"`
}

// HumanEvalSubmission represents one human engineer's completed blind evaluation form.
type HumanEvalSubmission struct {
	SchemaVersion            string                `json:"schema_version"`
	PacketID                 string                `json:"packet_id"`
	PacketSHA256             string                `json:"packet_sha256"`
	BlindArmID               string                `json:"blind_arm_id"`
	EvaluatorType            string                `json:"evaluator_type"` // MUST strictly equal "human"
	EvaluatorID              string                `json:"evaluator_id"`
	EvaluatedAt              string                `json:"evaluated_at"` // RFC3339 timestamp
	Scores                   map[string]any        `json:"scores"`       // Rubric dimension -> int 1..5 or "not_applicable"
	ArchitectureInsightScore int                   `json:"architecture_insight_score,omitempty"`
	FunctionalValueScore     int                   `json:"functional_value_score,omitempty"`
	CheckedRequirementsTotal int                   `json:"checked_requirements_total,omitempty"`
	MissedRequirementsCount  int                   `json:"missed_requirements_count,omitempty"`
	ItemRatings              []HumanEvalItemRating `json:"item_ratings,omitempty"`
	MissedIssueDescriptions  []string              `json:"missed_issue_descriptions,omitempty"`
	PreferredBlindArmID      string                `json:"preferred_blind_arm_id,omitempty"`
}

// HumanEvalArmMetrics aggregates unblinded human evaluation scores and all 7 explicit
// applicability-guarded human evaluation metrics for one true experimental arm.
type HumanEvalArmMetrics struct {
	TrueArm                                 string             `json:"true_arm"`
	EvaluatedPackets                        int                `json:"evaluated_packets"`
	SubmissionsCount                        int                `json:"submissions_count"`
	MeanScores                              map[string]float64 `json:"mean_scores"`
	UsefulItemRate                          float64            `json:"useful_item_rate"`
	ActionableItemRate                      float64            `json:"actionable_item_rate"`
	UsefulRecommendationPrecision           float64            `json:"useful_recommendation_precision"`
	UsefulRecommendationPrecisionApplicable bool               `json:"useful_recommendation_precision_applicable"`
	MissedRequirementRate                   float64            `json:"missed_requirement_rate"`
	MissedRequirementRateApplicable         bool               `json:"missed_requirement_rate_applicable"`
	ArchitectureInsightQuality              float64            `json:"architecture_insight_quality"`
	ArchitectureInsightQualityApplicable    bool               `json:"architecture_insight_quality_applicable"`
	FunctionalImprovementValue              float64            `json:"functional_improvement_value"`
	FunctionalImprovementValueApplicable    bool               `json:"functional_improvement_value_applicable"`
	FalsePositiveRate                       float64            `json:"false_positive_rate"`
	FalsePositiveRateApplicable             bool               `json:"false_positive_rate_applicable"`
	DeveloperAcceptanceRate                 float64            `json:"developer_acceptance_rate"`
	DeveloperAcceptanceRateApplicable       bool               `json:"developer_acceptance_rate_applicable"`
	InterRaterAgreement                     float64            `json:"inter_rater_agreement"`
	InterRaterAgreementApplicable           bool               `json:"inter_rater_agreement_applicable"`
	WinCount                                int                `json:"win_count"`
	WinRate                                 float64            `json:"win_rate"`
}

// HumanEvalArmSummary aliases HumanEvalArmMetrics for Phase 9 callers.
type HumanEvalArmSummary = HumanEvalArmMetrics

// HumanEvalCohortMetrics aggregates human scores per project cohort.
type HumanEvalCohortMetrics struct {
	Cohort            string             `json:"cohort"`
	SubmissionsCount  int                `json:"submissions_count"`
	EvaluatedPackets  int                `json:"evaluated_packets"`
	MeanScores        map[string]float64 `json:"mean_scores"`
	FalsePositiveRate float64            `json:"false_positive_rate"`
}

// HumanEvaluationReport explicitly discloses whether independent human-evaluated
// engineering-intelligence assessment has been conducted (never implied by automated suites)
// and reports all 7 applicability-guarded human evaluation metrics.
type HumanEvaluationReport struct {
	Executed                                bool                              `json:"executed"`
	Status                                  string                            `json:"status"` // "not_conducted" | "partial" | "completed"
	ProvenanceMode                          string                            `json:"provenance_mode,omitempty"`
	BundleID                                string                            `json:"bundle_id,omitempty"`
	ExportManifestSHA256                    string                            `json:"export_manifest_sha256,omitempty"`
	ExternalReceiptSHA256                   string                            `json:"external_receipt_sha256,omitempty"`
	AttestedBy                              string                            `json:"attested_by,omitempty"`
	AttestedAt                              string                            `json:"attested_at,omitempty"`
	EnrolledRosterUsed                      bool                              `json:"enrolled_roster_used,omitempty"`
	RubricDimensions                        []string                          `json:"rubric_dimensions,omitempty"`
	SubmissionSetDigest                     string                            `json:"submission_set_digest,omitempty"`
	UniqueEvaluators                        int                               `json:"unique_evaluators"`
	SubmissionsCount                        int                               `json:"submissions_count"`
	EvaluatedProjectIDs                     []string                          `json:"evaluated_project_ids,omitempty"`
	TotalRatedItems                         int                               `json:"total_rated_items"`
	HumanLoggedFNCount                      int                               `json:"human_logged_fn_count"`
	UsefulRecommendationPrecision           float64                           `json:"useful_recommendation_precision"`
	UsefulRecommendationPrecisionApplicable bool                              `json:"useful_recommendation_precision_applicable"`
	MissedRequirementRate                   float64                           `json:"missed_requirement_rate"`
	MissedRequirementRateApplicable         bool                              `json:"missed_requirement_rate_applicable"`
	ArchitectureInsightQuality              float64                           `json:"architecture_insight_quality"`
	ArchitectureInsightQualityApplicable    bool                              `json:"architecture_insight_quality_applicable"`
	FunctionalImprovementValue              float64                           `json:"functional_improvement_value"`
	FunctionalImprovementValueApplicable    bool                              `json:"functional_improvement_value_applicable"`
	FalsePositiveRate                       float64                           `json:"false_positive_rate"`
	FalsePositiveRateApplicable             bool                              `json:"false_positive_rate_applicable"`
	DeveloperAcceptanceRate                 float64                           `json:"developer_acceptance_rate"`
	DeveloperAcceptanceRateApplicable       bool                              `json:"developer_acceptance_rate_applicable"`
	InterRaterApplicable                    bool                              `json:"inter_rater_applicable"`
	InterRaterAgreement                     float64                           `json:"inter_rater_agreement"`
	InterRaterAgreementApplicable           bool                              `json:"inter_rater_agreement_applicable"`
	ByArm                                   map[string]HumanEvalArmMetrics    `json:"by_arm,omitempty"`
	ByCohort                                map[string]HumanEvalCohortMetrics `json:"by_cohort,omitempty"`
	Disclaimer                              string                            `json:"disclaimer,omitempty"`
}

// HumanEvalSummary aliases HumanEvaluationReport for Phase 9 callers.
type HumanEvalSummary = HumanEvaluationReport

// ProvenanceCohortStatus records execution status and provenance metadata for one
// strictly separated evaluation cohort (never pooled across cohort boundaries).
type ProvenanceCohortStatus struct {
	Executed           bool   `json:"executed"`
	Status             string `json:"status"`
	CaseCount          int    `json:"case_count"`
	SubmissionCount    int    `json:"submission_count"`
	TrustedAttestation bool   `json:"trusted_attestation"`
	SourceDescription  string `json:"source_description,omitempty"`
}

// EvaluationProvenanceBreakdown explicitly separates self-generated/offline fixtures,
// live external model runs, and independent operator-attested human evaluations.
type EvaluationProvenanceBreakdown struct {
	SelfGeneratedFixtures       ProvenanceCohortStatus `json:"self_generated_fixtures"`
	LiveModelResults            ProvenanceCohortStatus `json:"live_model_results"`
	IndependentHumanEvaluations ProvenanceCohortStatus `json:"independent_human_evaluations"`
	Pooled                      bool                   `json:"pooled"` // ALWAYS false — never pool cohorts
}

// IndependentIntelligenceReport aggregates engineering intelligence metrics across
// independent multi-language projects, external OSS slices, and live production codebase packages.
type IndependentIntelligenceReport struct {
	EvaluationMode                 string                          `json:"evaluation_mode"`
	GeneratedAt                    time.Time                       `json:"generated_at"`
	Projects                       []IndependentProjectResult      `json:"projects"`
	RequirementOmissionRecall      float64                         `json:"requirement_omission_recall"`
	FunctionalCompletenessRecall   float64                         `json:"functional_completeness_recall"`
	ImplicitGapApplicable          bool                            `json:"implicit_gap_applicable"`
	ImplicitGapRecall              float64                         `json:"implicit_gap_recall"`
	ArchitectureInsightQuality     float64                         `json:"architecture_insight_quality"`
	ArchitectureInsightPrecision   float64                         `json:"architecture_insight_precision"`
	BlastRadiusRecall              float64                         `json:"blast_radius_recall"`
	BlastRadiusPrecisionApplicable bool                            `json:"blast_radius_precision_applicable"`
	BlastRadiusPrecision           float64                         `json:"blast_radius_precision"`
	UsefulRecommendationPrecision  float64                         `json:"useful_recommendation_precision"`
	FalsePositiveRate              float64                         `json:"false_positive_rate"`
	EvidenceAccuracy               float64                         `json:"evidence_accuracy"`
	RecommendationAcceptanceRate   float64                         `json:"recommendation_acceptance_rate"`
	RegressionDetectionRate        float64                         `json:"regression_detection_rate"`
	FindingLevelFPCount            int                             `json:"finding_level_fp_count"`
	FindingLevelFNCount            int                             `json:"finding_level_fn_count"`
	CostPerUsefulApplicable        bool                            `json:"cost_per_useful_applicable"`
	CostPerUsefulRecommendation    float64                         `json:"cost_per_useful_recommendation"`
	TotalCostUSD                   float64                         `json:"total_cost_usd"`
	TotalLatencyMs                 int64                           `json:"total_latency_ms"`
	CrossLanguageQuality           *CrossLanguageQualityReport     `json:"cross_language_quality,omitempty"`
	StaticOnly                     *IndependentMetricSummary       `json:"static_only,omitempty"`
	CuratedFixtures                *IndependentMetricSummary       `json:"curated_fixtures,omitempty"`
	ExternalRepos                  *IndependentMetricSummary       `json:"external_repos,omitempty"`
	LiveInternalRepos              *IndependentMetricSummary       `json:"live_internal_repos,omitempty"`
	WorkflowAccuracy               *BusinessWorkflowAccuracyReport `json:"workflow_accuracy,omitempty"`
	CodingTaskQuality              *CodingTaskQualityReport        `json:"coding_task_quality,omitempty"`
	ModelAssisted                  *ModelAssistedBenchmarkReport   `json:"model_assisted,omitempty"`
	HumanEvaluation                *HumanEvaluationReport          `json:"human_evaluation,omitempty"`
	ProvenanceBreakdown            *EvaluationProvenanceBreakdown  `json:"provenance_breakdown,omitempty"`
	GateCoverage                   string                          `json:"gate_coverage,omitempty"`
	Limitations                    []string                        `json:"limitations,omitempty"`
}
