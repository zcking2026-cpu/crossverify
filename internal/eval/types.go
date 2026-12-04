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
