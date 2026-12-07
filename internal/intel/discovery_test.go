package intel

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func makeValidTestOpportunity(ref string) types.DiscoveryOpportunity {
	return types.DiscoveryOpportunity{
		ID:                      "disc:test:valid",
		Title:                   "Add unit tests for API handler",
		Perspective:             types.PerspectiveReliability,
		EpistemicTier:           types.EpistemicInferred,
		WhatIsMissing:           "API handler lacks unit test coverage for error responses.",
		WhyItMatters:            "Untested HTTP handlers regress silently during refactors.",
		AffectedWorkflow:        "Request handling and CI verification.",
		EvidenceRefs:            []string{ref},
		ConsequenceIfUnresolved: "Malformed requests could panic or return incorrect status codes.",
		RecommendedSolution:     "Add table-driven unit tests covering nominal and error paths.",
		EstimatedCost:           "Low (0.5 day).",
		ExpectedBenefit:         "Prevents regressions in user-facing API behavior.",
		UserValue:               4,
		EngineeringImpact:       4,
		ImplementationCost:      2,
		TechnicalRisk:           1,
		Confidence:              0.8,
	}
}

func TestComputePriorityScoreExactFormulaAndRounding(t *testing.T) {
	cases := []struct {
		name       string
		userValue  int
		engImpact  int
		implCost   int
		techRisk   int
		confidence float64
		want       float64
	}{
		{
			name:       "maximum_value_minimum_cost",
			userValue:  5,
			engImpact:  5,
			implCost:   1,
			techRisk:   1,
			confidence: 1.0,
			// (1.75 + 1.75 + 1.50) / (1.0 + 0.15 + 0.15) = 5.0 / 1.30 = 3.8461538... -> 3.85
			want: 3.85,
		},
		{
			name:       "mid_range_fractional_rounding",
			userValue:  4,
			engImpact:  3,
			implCost:   2,
			techRisk:   2,
			confidence: 0.8,
			// (1.40 + 1.05 + 1.20) / (1.0 + 0.30 + 0.30) = 3.65 / 1.60 = 2.28125 -> 2.28
			want: 2.28,
		},
		{
			name:       "minimum_value_maximum_cost",
			userValue:  1,
			engImpact:  1,
			implCost:   5,
			techRisk:   5,
			confidence: 0.0,
			// (0.35 + 0.35 + 0.00) / (1.0 + 0.75 + 0.75) = 0.70 / 2.50 = 0.28
			want: 0.28,
		},
		{
			name:       "exact_integer_result",
			userValue:  3,
			engImpact:  4,
			implCost:   3,
			techRisk:   1,
			confidence: 0.5,
			// (1.05 + 1.40 + 0.75) / (1.0 + 0.45 + 0.15) = 3.20 / 1.60 = 2.00
			want: 2.0,
		},
		{
			name:       "high_confidence_asymmetric_cost_risk",
			userValue:  5,
			engImpact:  4,
			implCost:   4,
			techRisk:   3,
			confidence: 0.9,
			// (1.75 + 1.40 + 1.35) / (1.0 + 0.60 + 0.45) = 4.50 / 2.05 = 2.19512195... -> 2.20
			want: 2.2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputePriorityScore(tc.userValue, tc.engImpact, tc.implCost, tc.techRisk, tc.confidence)
			if got != tc.want {
				t.Fatalf("ComputePriorityScore(%d,%d,%d,%d,%v) = %v, want %v",
					tc.userValue, tc.engImpact, tc.implCost, tc.techRisk, tc.confidence, got, tc.want)
			}
		})
	}
}

func TestValidateOpportunityRejectionsAndNormalization(t *testing.T) {
	ws := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.go")
	if err := os.WriteFile(outsideFile, []byte("package outside\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/valtest\n\ngo 1.24\n",
		"pkg/api/api.go": `package api

func Handle() {}
`,
		".env": "API_KEY=sk-proj1234567890abcdef1234567890\n",
	})

	sb := newTestSandbox(t, ws, []string{"*.customdeny"})
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Happy path: validates, normalizes citations, recomputes priority score, redacts secrets, generates ID when omitted.
	secretTok := "sk-proj1234567890abcdef1234567890"
	good := makeValidTestOpportunity("./pkg\\api\\api.go:3")
	good.ID = ""
	good.PriorityScore = 999.99 // tampered score must be deterministically overwritten
	good.WhyItMatters = "Contains leaked token " + secretTok + " in prose."
	good.EvidenceRefs = []string{"./pkg\\api\\api.go:3", "pkg/api/api.go#L1-L3"}

	validated, err := ValidateOpportunity(sb, g, good)
	if err != nil {
		t.Fatalf("expected valid opportunity to pass, got error: %v", err)
	}
	wantScore := ComputeOpportunityPriorityScore(
		good.UserValue,
		good.EngineeringImpact,
		good.ImplementationCost,
		good.TechnicalRisk,
		validated.DependencyImpact,
		validated.LongTermMaintenanceBenefit,
		good.Confidence,
	)
	if validated.PriorityScore != wantScore {
		t.Fatalf("PriorityScore = %v, want %v", validated.PriorityScore, wantScore)
	}
	if validated.DependencyImpact < 1 || validated.DependencyImpact > 5 {
		t.Fatalf("DependencyImpact = %d, want [1..5]", validated.DependencyImpact)
	}
	if validated.LongTermMaintenanceBenefit < 1 || validated.LongTermMaintenanceBenefit > 5 {
		t.Fatalf("LongTermMaintenanceBenefit = %d, want [1..5]", validated.LongTermMaintenanceBenefit)
	}
	if !validated.ActionTier.IsValid() {
		t.Fatalf("expected valid ActionTier, got %q", validated.ActionTier)
	}
	if validated.ID == "" {
		t.Fatalf("expected deterministic ID to be generated when omitted")
	}
	if strings.Contains(validated.WhyItMatters, secretTok) || !strings.Contains(validated.WhyItMatters, "[REDACTED_SECRET]") {
		t.Fatalf("expected secret in WhyItMatters to be redacted, got %q", validated.WhyItMatters)
	}
	wantRefs := []string{"pkg/api/api.go#L1-L3", "pkg/api/api.go:3"}
	if !slices.Equal(validated.EvidenceRefs, wantRefs) {
		t.Fatalf("EvidenceRefs = %v, want %v", validated.EvidenceRefs, wantRefs)
	}

	// Nil sandbox / nil graph rejections.
	if _, err := ValidateOpportunity(nil, g, makeValidTestOpportunity("pkg/api/api.go")); err == nil {
		t.Fatalf("expected error for nil sandbox")
	}
	if _, err := ValidateOpportunity(sb, nil, makeValidTestOpportunity("pkg/api/api.go")); err == nil {
		t.Fatalf("expected error for nil graph")
	}

	// Rejection table covering all 8 mandatory fields, 6 score bounds, paths, deny checks, and evolution risk rules.
	rejectCases := []struct {
		name   string
		mutate func(o *types.DiscoveryOpportunity)
	}{
		{name: "invalid_perspective", mutate: func(o *types.DiscoveryOpportunity) { o.Perspective = "not_a_perspective" }},
		{name: "invalid_epistemic_tier", mutate: func(o *types.DiscoveryOpportunity) { o.EpistemicTier = "UNKNOWN" }},
		{name: "missing_title", mutate: func(o *types.DiscoveryOpportunity) { o.Title = "   " }},
		{name: "missing_what_is_missing", mutate: func(o *types.DiscoveryOpportunity) { o.WhatIsMissing = "  \t " }},
		{name: "missing_why_it_matters", mutate: func(o *types.DiscoveryOpportunity) { o.WhyItMatters = "" }},
		{name: "missing_affected_workflow", mutate: func(o *types.DiscoveryOpportunity) { o.AffectedWorkflow = " " }},
		{name: "missing_evidence_refs", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = nil }},
		{name: "empty_evidence_ref_element", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{"  "} }},
		{name: "missing_consequence", mutate: func(o *types.DiscoveryOpportunity) { o.ConsequenceIfUnresolved = "" }},
		{name: "missing_recommended_solution", mutate: func(o *types.DiscoveryOpportunity) { o.RecommendedSolution = "\n" }},
		{name: "missing_estimated_cost", mutate: func(o *types.DiscoveryOpportunity) { o.EstimatedCost = "" }},
		{name: "missing_expected_benefit", mutate: func(o *types.DiscoveryOpportunity) { o.ExpectedBenefit = " " }},
		{name: "user_value_zero", mutate: func(o *types.DiscoveryOpportunity) { o.UserValue = 0 }},
		{name: "user_value_six", mutate: func(o *types.DiscoveryOpportunity) { o.UserValue = 6 }},
		{name: "eng_impact_zero", mutate: func(o *types.DiscoveryOpportunity) { o.EngineeringImpact = 0 }},
		{name: "eng_impact_six", mutate: func(o *types.DiscoveryOpportunity) { o.EngineeringImpact = 6 }},
		{name: "impl_cost_zero", mutate: func(o *types.DiscoveryOpportunity) { o.ImplementationCost = 0 }},
		{name: "impl_cost_six", mutate: func(o *types.DiscoveryOpportunity) { o.ImplementationCost = 6 }},
		{name: "tech_risk_zero", mutate: func(o *types.DiscoveryOpportunity) { o.TechnicalRisk = 0 }},
		{name: "tech_risk_six", mutate: func(o *types.DiscoveryOpportunity) { o.TechnicalRisk = 6 }},
		{name: "confidence_negative", mutate: func(o *types.DiscoveryOpportunity) { o.Confidence = -0.1 }},
		{name: "confidence_above_one", mutate: func(o *types.DiscoveryOpportunity) { o.Confidence = 1.1 }},
		{name: "confidence_nan", mutate: func(o *types.DiscoveryOpportunity) { o.Confidence = math.NaN() }},
		{name: "confidence_pos_inf", mutate: func(o *types.DiscoveryOpportunity) { o.Confidence = math.Inf(1) }},
		{name: "confidence_neg_inf", mutate: func(o *types.DiscoveryOpportunity) { o.Confidence = math.Inf(-1) }},
		{name: "dep_impact_negative", mutate: func(o *types.DiscoveryOpportunity) { o.DependencyImpact = -1 }},
		{name: "dep_impact_six", mutate: func(o *types.DiscoveryOpportunity) { o.DependencyImpact = 6 }},
		{name: "maint_benefit_negative", mutate: func(o *types.DiscoveryOpportunity) { o.LongTermMaintenanceBenefit = -1 }},
		{name: "maint_benefit_six", mutate: func(o *types.DiscoveryOpportunity) { o.LongTermMaintenanceBenefit = 6 }},
		{name: "nonexistent_file_path", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{"pkg/api/phantom.go:10"} }},
		{name: "inline_evidence_ref", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{"inline:summary"} }},
		{name: "denied_env_path", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{".env"} }},
		{name: "denied_env_path_with_line", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{".env:1"} }},
		{name: "mixed_valid_and_denied_path", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{"pkg/api/api.go", ".env"} }},
		{name: "traversal_escape_path", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{"../outside.go"} }},
		{name: "absolute_outside_path", mutate: func(o *types.DiscoveryOpportunity) { o.EvidenceRefs = []string{outsideFile} }},
		{name: "invalid_evolution_category", mutate: func(o *types.DiscoveryOpportunity) {
			o.EvolutionCategory = "bogus_risk"
			o.EpistemicTier = types.EpistemicSpeculative
			o.Assumptions = []string{"Growth assumption"}
		}},
		{name: "evolution_risk_missing_assumptions", mutate: func(o *types.DiscoveryOpportunity) {
			o.EvolutionCategory = types.RiskScalability
			o.EpistemicTier = types.EpistemicSpeculative
			o.Assumptions = nil
		}},
		{name: "evolution_risk_blank_assumptions", mutate: func(o *types.DiscoveryOpportunity) {
			o.EvolutionCategory = types.RiskScalability
			o.EpistemicTier = types.EpistemicSpeculative
			o.Assumptions = []string{"   ", "\t"}
		}},
		{name: "evolution_risk_claiming_confirmed", mutate: func(o *types.DiscoveryOpportunity) {
			o.EvolutionCategory = types.RiskScalability
			o.EpistemicTier = types.EpistemicConfirmed
			o.Assumptions = []string{"Traffic grows 10x"}
		}},
		{name: "evolution_risk_claiming_inferred", mutate: func(o *types.DiscoveryOpportunity) {
			o.EvolutionCategory = types.RiskScalability
			o.EpistemicTier = types.EpistemicInferred
			o.Assumptions = []string{"Traffic grows 10x"}
		}},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			cand := makeValidTestOpportunity("pkg/api/api.go")
			tc.mutate(&cand)
			if _, err := ValidateOpportunity(sb, g, cand); err == nil {
				t.Fatalf("expected ValidateOpportunity to reject case %q, but it succeeded", tc.name)
			}
		})
	}

	// Valid evolution risk with SPECULATIVE + non-empty Assumptions passes and redacts secrets in Assumptions.
	validRisk := makeValidTestOpportunity("pkg/api/api.go")
	validRisk.EvolutionCategory = types.RiskScalability
	validRisk.EpistemicTier = types.EpistemicSpeculative
	validRisk.Assumptions = []string{"Traffic grows 10x with token " + secretTok}
	gotRisk, err := ValidateOpportunity(sb, g, validRisk)
	if err != nil {
		t.Fatalf("expected valid evolution risk to pass, got: %v", err)
	}
	if len(gotRisk.Assumptions) != 1 || strings.Contains(gotRisk.Assumptions[0], secretTok) {
		t.Fatalf("expected redacted assumption, got %v", gotRisk.Assumptions)
	}

	// Tightened deny policy must reject an already-indexed graph path immediately.
	tightSB := newTestSandbox(t, ws, []string{"pkg/api/*"})
	if _, err := ValidateOpportunity(tightSB, g, makeValidTestOpportunity("pkg/api/api.go")); err == nil {
		t.Fatalf("expected ValidateOpportunity to reject indexed path denied by tightened sandbox policy")
	}
}

func TestValidateAndRankOpportunitiesDedupSortAndCap(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":         "module example.com/rank\n\ngo 1.24\n",
		"pkg/a/a.go":     "package a\nfunc A() {}\n",
		"pkg/b/b.go":     "package b\nfunc B() {}\n",
		"pkg/c/c.go":     "package c\nfunc C() {}\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Construct items exercising all 4 sort tie-breakers:
	// PriorityScore desc -> UserValue desc -> EngineeringImpact desc -> ID asc.
	high := makeValidTestOpportunity("pkg/a/a.go")
	high.ID = "id-high"
	high.Title = "High priority item"
	high.UserValue, high.EngineeringImpact, high.ImplementationCost, high.TechnicalRisk, high.Confidence = 5, 5, 1, 1, 1.0 // 3.85

	// Tie on PriorityScore with different UserValue:
	// (5, 3, 2, 2, 0.8) -> (1.75+1.05+1.20)/1.60 = 4.00/1.60 = 2.50
	// (3, 5, 2, 2, 0.8) -> (1.05+1.75+1.20)/1.60 = 4.00/1.60 = 2.50
	tieUVHigh := makeValidTestOpportunity("pkg/b/b.go")
	tieUVHigh.ID = "id-z-uv5"
	tieUVHigh.Title = "Tie score higher user value"
	tieUVHigh.UserValue, tieUVHigh.EngineeringImpact, tieUVHigh.ImplementationCost, tieUVHigh.TechnicalRisk, tieUVHigh.Confidence = 5, 3, 2, 2, 0.8

	tieUVLow := makeValidTestOpportunity("pkg/b/b.go")
	tieUVLow.ID = "id-a-uv3"
	tieUVLow.Title = "Tie score lower user value"
	tieUVLow.UserValue, tieUVLow.EngineeringImpact, tieUVLow.ImplementationCost, tieUVLow.TechnicalRisk, tieUVLow.Confidence = 3, 5, 2, 2, 0.8

	// Tie on PriorityScore, UserValue, EngineeringImpact -> ID asc wins.
	tieIDB := makeValidTestOpportunity("pkg/c/c.go")
	tieIDB.ID = "id-b"
	tieIDB.Title = "Tie id B"
	tieIDB.UserValue, tieIDB.EngineeringImpact, tieIDB.ImplementationCost, tieIDB.TechnicalRisk, tieIDB.Confidence = 3, 3, 2, 2, 0.5

	tieIDA := makeValidTestOpportunity("pkg/c/c.go")
	tieIDA.ID = "id-a"
	tieIDA.Title = "Tie id A"
	tieIDA.UserValue, tieIDA.EngineeringImpact, tieIDA.ImplementationCost, tieIDA.TechnicalRisk, tieIDA.Confidence = 3, 3, 2, 2, 0.5

	// Duplicate of high with different EvidenceRefs order / case title.
	dupHigh := high
	dupHigh.ID = "id-high-dup"
	dupHigh.Title = "high priority item"
	dupHigh.UserValue = 4 // lower score; higher-ranked duplicate should survive

	// Invalid item (missing file).
	invalid := makeValidTestOpportunity("pkg/missing/x.go")
	invalid.ID = "id-invalid"

	raw := []types.DiscoveryOpportunity{tieIDB, dupHigh, invalid, tieUVLow, tieIDA, high, tieUVHigh}
	valid, rejected := ValidateAndRankOpportunities(sb, g, raw, 0)
	if rejected != 1 {
		t.Fatalf("rejected = %d, want 1", rejected)
	}
	gotIDs := make([]string, len(valid))
	for i, v := range valid {
		gotIDs[i] = v.ID
	}
	wantIDs := []string{"id-high", "id-z-uv5", "id-a-uv3", "id-a", "id-b"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("ranked IDs = %v, want %v", gotIDs, wantIDs)
	}

	// Truncation to explicit maxItems.
	capped, _ := ValidateAndRankOpportunities(sb, g, raw, 2)
	if len(capped) != 2 || capped[0].ID != "id-high" || capped[1].ID != "id-z-uv5" {
		t.Fatalf("capped(2) = %v, want [id-high id-z-uv5]", capped)
	}

	// Hard max cap at 100 even when maxItems > 100.
	many := make([]types.DiscoveryOpportunity, 120)
	for i := range many {
		item := makeValidTestOpportunity("pkg/a/a.go")
		item.ID = "many-" + strings.Repeat("0", 3-len(string(rune('0'+i%10))))
		item.Title = "Distinct opportunity #" + string(rune('A'+i/26)) + string(rune('a'+i%26))
		many[i] = item
	}
	cappedMax, rejMany := ValidateAndRankOpportunities(sb, g, many, 500)
	if rejMany != 0 {
		t.Fatalf("unexpected rejections: %d", rejMany)
	}
	if len(cappedMax) != 100 {
		t.Fatalf("len(cappedMax) = %d, want 100", len(cappedMax))
	}
}

func TestRunDiscoverySyntheticGoRepoAllPerspectivesEvolutionRisksAndDrift(t *testing.T) {
	ws := t.TempDir()

	// Build >25 KiB Go file for code_quality / maintainability / performance triggers.
	var bigBuf strings.Builder
	bigBuf.WriteString("package large\n\nimport \"example.com/synth/pkg/core\"\n\n")
	for i := 0; i < 18; i++ {
		bigBuf.WriteString("// Routine computes deterministic processing step and records audit telemetry.\n")
		bigBuf.WriteString("func Routine" + string(rune('A'+i)) + "(acc core.AccountRecord) string {\n")
		bigBuf.WriteString("\t// " + strings.Repeat("payload-padding-segment-", 55) + "\n")
		bigBuf.WriteString("\treturn acc.ID\n}\n\n")
	}
	if bigBuf.Len() <= discOversizedFileBytes {
		t.Fatalf("test setup error: large file size %d <= %d", bigBuf.Len(), discOversizedFileBytes)
	}

	writeTestFiles(t, ws, map[string]string{
		"go.mod": `module example.com/synth

go 1.24

require (
	gopkg.in/yaml.v3 v3.0.1
)
`,
		"README.md": `# Synthetic Service

## Features
- Support account creation and lookup
- Export audit telemetry in Prometheus OpenMetrics format
`,
		".env": "SECRET_KEY=sk-proj1234567890abcdef1234567890\n",
		"pkg/core/core.go": `package core

// AccountRecord represents persisted user account state.
type AccountRecord struct {
	ID    string
	Email string
}

// SessionState tracks persisted session records.
type SessionState struct {
	TokenID string
}

func CreateAccount(id, email string) AccountRecord {
	return AccountRecord{ID: id, Email: email}
}

func LookupAccount(id string) AccountRecord {
	return AccountRecord{ID: id}
}

func SaveSession(s SessionState) error {
	return nil
}
`,
		"pkg/core/core_test.go": `package core

import "testing"

func TestCreateAccount(t *testing.T) {
	acc := CreateAccount("1", "a@example.com")
	if acc.ID != "1" {
		t.Fatal("unexpected id")
	}
}
`,
		"pkg/api/server.go": `package api

import (
	"net/http"

	"example.com/synth/pkg/core"
)

type CreateRequest struct {
	ID    string
	Email string
}

func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/accounts", HandleCreateAccount)
}

func HandleCreateAccount(w http.ResponseWriter, r *http.Request) {
	_ = core.CreateAccount("1", "u@example.com")
}

func UpdateAccount(req CreateRequest) error {
	_ = core.LookupAccount(req.ID)
	return nil
}
`,
		"pkg/worker/worker.go": `package worker

import "example.com/synth/pkg/core"

func ProcessAccount(id string) core.AccountRecord {
	return core.LookupAccount(id)
}
`,
		"pkg/worker/worker_test.go": `package worker

import "testing"

func TestProcessAccount(t *testing.T) {
	_ = ProcessAccount("1")
}
`,
		"pkg/large/large.go": bigBuf.String(),
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	if !g.Complete {
		t.Fatalf("expected initial synced graph to be complete; warnings=%v", g.Warnings)
	}

	// Capture workspace file inventory before RunDiscovery to assert read-only zero writes.
	beforeWalk, _, err := sb.WalkWorkspaceFiles(1000)
	if err != nil {
		t.Fatalf("WalkWorkspaceFiles before: %v", err)
	}

	res, err := RunDiscovery(sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      50,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}

	afterWalk, _, err := sb.WalkWorkspaceFiles(1000)
	if err != nil {
		t.Fatalf("WalkWorkspaceFiles after: %v", err)
	}
	if len(beforeWalk) != len(afterWalk) {
		t.Fatalf("RunDiscovery mutated workspace file count: before=%d after=%d", len(beforeWalk), len(afterWalk))
	}

	if !res.ClosureVerified {
		t.Fatalf("expected ClosureVerified=true on fresh synced repo, stale=%v warnings=%v", res.StalePaths, res.Warnings)
	}
	if res.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=false on fresh synced repo, stale=%v warnings=%v", res.StalePaths, res.Warnings)
	}
	if res.RejectedCount != 0 {
		t.Fatalf("expected zero rejected static candidates, got %d", res.RejectedCount)
	}
	if len(res.Opportunities) == 0 {
		t.Fatalf("expected non-empty discovery opportunities")
	}
	if len(res.EvolutionRisks) == 0 {
		t.Fatalf("expected non-empty evolution risks")
	}

	// Verify all 10 perspectives are represented on this rich synthetic repo.
	seenPersp := make(map[types.DiscoveryPerspective]bool)
	var untestedAPIOpp *types.DiscoveryOpportunity
	for i := range res.Opportunities {
		opp := res.Opportunities[i]
		seenPersp[opp.Perspective] = true
		if _, verr := ValidateOpportunity(sb, g, opp); verr != nil {
			t.Fatalf("emitted opportunity %q failed ValidateOpportunity: %v", opp.ID, verr)
		}
		for _, ref := range opp.EvidenceRefs {
			if strings.Contains(ref, ".env") {
				t.Fatalf("denied .env leaked into opportunity %q evidence_refs: %v", opp.ID, opp.EvidenceRefs)
			}
		}
		if opp.ID == "disc:reliability:untested:pkg/api" {
			cp := opp
			untestedAPIOpp = &cp
		}
		if i > 0 {
			prev := res.Opportunities[i-1]
			if discOpportunityBefore(opp, prev) {
				t.Fatalf("opportunities not deterministically sorted at index %d: %+v before %+v", i, prev.ID, opp.ID)
			}
		}
	}

	for _, wantPersp := range types.AllDiscoveryPerspectives() {
		if !seenPersp[wantPersp] {
			t.Errorf("expected discovery opportunity for perspective %q; got perspectives=%v", wantPersp, seenPersp)
		}
	}

	if untestedAPIOpp == nil {
		t.Fatalf("expected untested API opportunity disc:reliability:untested:pkg/api")
	}
	if untestedAPIOpp.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected exhaustive untested API module on fresh verified Go repo to be CONFIRMED, got %q (warnings=%v)",
			untestedAPIOpp.EpistemicTier, res.Warnings)
	}

	// Verify all evolution risks are SPECULATIVE with non-empty Assumptions and concrete categories.
	seenRiskCats := make(map[types.EvolutionRiskCategory]bool)
	for _, risk := range res.EvolutionRisks {
		seenRiskCats[risk.EvolutionCategory] = true
		if risk.EpistemicTier != types.EpistemicSpeculative {
			t.Fatalf("evolution risk %q has tier %q, want SPECULATIVE", risk.ID, risk.EpistemicTier)
		}
		if len(risk.Assumptions) == 0 {
			t.Fatalf("evolution risk %q has empty Assumptions", risk.ID)
		}
		if _, verr := ValidateOpportunity(sb, g, risk); verr != nil {
			t.Fatalf("emitted evolution risk %q failed ValidateOpportunity: %v", risk.ID, verr)
		}
		for _, ref := range risk.EvidenceRefs {
			if strings.Contains(ref, ".env") {
				t.Fatalf("denied .env leaked into evolution risk %q evidence_refs: %v", risk.ID, risk.EvidenceRefs)
			}
		}
	}
	for _, wantCat := range types.AllEvolutionRiskCategories() {
		if !seenRiskCats[wantCat] {
			t.Errorf("expected evolution risk for category %q; got categories=%v", wantCat, seenRiskCats)
		}
	}

	// Verify FocusPaths scopes opportunities to pkg/api only.
	focusedRes, err := RunDiscovery(sb, g, DiscoverOptions{
		FocusPaths:            []string{"pkg/api"},
		IncludeEvolutionRisks: true,
		MaxOpportunities:      50,
	})
	if err != nil {
		t.Fatalf("RunDiscovery focused pkg/api: %v", err)
	}
	if len(focusedRes.Opportunities) == 0 {
		t.Fatalf("expected non-empty focused opportunities for pkg/api")
	}
	for _, opp := range focusedRes.Opportunities {
		hasAPI := false
		for _, ref := range opp.EvidenceRefs {
			if strings.HasPrefix(ref, "pkg/api/") {
				hasAPI = true
				break
			}
		}
		if !hasAPI {
			t.Errorf("focused pkg/api opportunity %q missing pkg/api evidence ref: %v", opp.ID, opp.EvidenceRefs)
		}
	}

	// Mutate workspace on disk (add unindexed test file for another package / edit worker) WITHOUT re-syncing g.
	writeTestFiles(t, ws, map[string]string{
		"pkg/unindexed/extra.go": "package unindexed\nfunc Extra() {}\n",
	})

	driftedRes, err := RunDiscovery(sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      50,
	})
	if err != nil {
		t.Fatalf("RunDiscovery after drift: %v", err)
	}
	if !driftedRes.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=true after unindexed workspace write")
	}
	if len(driftedRes.StalePaths) == 0 {
		t.Fatalf("expected non-empty StalePaths after drift")
	}

	foundDowngraded := false
	for _, opp := range driftedRes.Opportunities {
		if opp.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("opportunity %q illegally claimed CONFIRMED after workspace drift", opp.ID)
		}
		if opp.ID == "disc:reliability:untested:pkg/api" {
			foundDowngraded = true
			if opp.EpistemicTier != types.EpistemicInferred {
				t.Fatalf("expected untested API opportunity to downgrade to INFERRED after drift, got %q", opp.EpistemicTier)
			}
		}
	}
	if !foundDowngraded {
		t.Fatalf("expected disc:reliability:untested:pkg/api in drifted result")
	}
}

func TestRunDiscoveryGoParseFailureAndSensitiveFocusPath(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":             "module example.com/broken\n\ngo 1.24\n",
		"pkg/broken/bad.go":  "package broken\nfunc SyntaxBroken( {\n",
		"pkg/clean/clean.go": "package clean\nfunc Run() {}\n",
		".env":               "TOKEN=sk-proj1234567890abcdef1234567890\n",
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	res, err := RunDiscovery(sb, g, DiscoverOptions{
		Perspectives: []types.DiscoveryPerspective{
			types.PerspectiveCodeQuality,
			types.PerspectiveReliability,
		},
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}

	foundParseErr := false
	for _, opp := range res.Opportunities {
		if opp.ID == "disc:code_quality:parse_error:pkg/broken/bad.go" {
			foundParseErr = true
		}
		// Because a Go file failed AST parsing, exhaustiveConfirmed must be false -> no CONFIRMED untested claims.
		if opp.Perspective == types.PerspectiveReliability && opp.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("expected reliability claim to be downgraded when Go AST parse fails, got CONFIRMED for %q", opp.ID)
		}
	}
	if !foundParseErr {
		t.Fatalf("expected code_quality parse error opportunity for pkg/broken/bad.go")
	}

	// FocusPaths containing only sensitive path must fail closed with warning and zero items.
	sensRes, err := RunDiscovery(sb, g, DiscoverOptions{
		FocusPaths:            []string{".env"},
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		t.Fatalf("RunDiscovery sensitive focus: %v", err)
	}
	if len(sensRes.Opportunities) != 0 || len(sensRes.EvolutionRisks) != 0 {
		t.Fatalf("expected zero results when focus path is exclusively denied .env, got opps=%d risks=%d",
			len(sensRes.Opportunities), len(sensRes.EvolutionRisks))
	}
	if len(sensRes.Warnings) == 0 {
		t.Fatalf("expected warning when sensitive focus path was filtered")
	}
}

func TestBuildDiscoveryModelPromptRedactionAndDenyFiltering(t *testing.T) {
	ws := t.TempDir()
	secretTok := "ghp_1234567890abcdef1234567890"
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/prompt\n\ngo 1.24\n",
		"README.md": "# Prompt Demo\n\n- Integrate external billing webhook\n",
		"pkg/svc/svc.go": "package svc\nfunc Process() {}\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Simulate tainted graph state with a sensitive path and a raw secret string to verify defense-in-depth.
	tainted := types.CloneProjectKnowledgeGraph(*g)
	tainted.Files[".env"] = types.KnowledgeFileState{Path: ".env", Language: "env", ExtractorKind: ExtractorMetadataOnly}
	tainted.Nodes["req:injected"] = types.KnowledgeNode{
		ID:          "req:injected",
		Kind:        types.NodeRequirement,
		Name:        "Secret token " + secretTok,
		Path:        "README.md",
		Line:        99,
		Summary:     "Use credential " + secretTok,
		SourcePaths: []string{"README.md"},
	}

	staticRes, err := RunDiscovery(sb, g, DiscoverOptions{IncludeEvolutionRisks: true})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}

	sysPrompt, userPrompt := BuildDiscoveryModelPrompt(&tainted, staticRes, DiscoverOptions{
		IncludeEvolutionRisks: true,
		FocusPaths:            []string{".env", "pkg/svc"},
	})

	combined := sysPrompt + "\n" + userPrompt
	if strings.Contains(combined, secretTok) {
		t.Fatalf("raw secret leaked into discovery model prompt")
	}
	if !strings.Contains(combined, "[REDACTED_SECRET]") {
		t.Fatalf("expected [REDACTED_SECRET] marker in prompt after secret redaction")
	}
	if strings.Contains(userPrompt, "- .env") || strings.Contains(userPrompt, "Focus paths: .env") {
		t.Fatalf("sensitive .env path leaked into userPrompt:\n%s", userPrompt)
	}
	for _, required := range []string{
		"\"opportunities\"",
		"\"evolution_risks\"",
		"what_is_missing",
		"expected_benefit",
		"pkg/svc/svc.go",
		"README.md",
		"Integrate external billing webhook",
	} {
		if !strings.Contains(combined, required) {
			t.Errorf("expected prompt to contain %q", required)
		}
	}
}

func TestMergeModelDiscoveryClampingRejectionAndDeterministicSort(t *testing.T) {
	ws := t.TempDir()
	secretTok := "sk-proj1234567890abcdef1234567890"
	writeTestFiles(t, ws, map[string]string{
		"go.mod":         "module example.com/merge\n\ngo 1.24\n",
		"pkg/api/api.go": "package api\nfunc Serve() {}\n",
		"pkg/db/db.go":   "package db\nfunc Save() {}\n",
		".env":           "API_KEY=" + secretTok + "\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	baseOpp := makeValidTestOpportunity("pkg/db/db.go")
	baseOpp.ID = "static-db-1"
	baseOpp.Title = "Static DB coverage gap"
	baseOpp.UserValue, baseOpp.EngineeringImpact, baseOpp.ImplementationCost, baseOpp.TechnicalRisk, baseOpp.Confidence = 3, 3, 2, 2, 0.7
	baseOpp.PriorityScore = ComputePriorityScore(3, 3, 2, 2, 0.7)

	base := DiscoverResult{
		Opportunities:    []types.DiscoveryOpportunity{baseOpp},
		ClosureVerified:  true,
		InventoryDrifted: false,
	}

	rawModelJSON := "```json\n" + `{
  "opportunities": [
    {
      "id": "model-api-high",
      "title": "Add request timeout middleware to pkg/api",
      "perspective": "reliability",
      "epistemic_tier": "CONFIRMED",
      "what_is_missing": "Serve handler lacks context timeout enforcement.",
      "why_it_matters": "Hung requests exhaust worker goroutines under slow clients.",
      "affected_workflow": "Inbound HTTP request serving in pkg/api.",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Service becomes unresponsive during upstream stalls.",
      "recommended_solution": "Wrap Serve with http.TimeoutHandler; never log ` + secretTok + `.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Bounds request latency and prevents goroutine exhaustion.",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.9
    },
    {
      "id": "model-speculative-ok",
      "title": "Consider structured tracing in pkg/db",
      "perspective": "performance",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Save lacks trace span instrumentation.",
      "why_it_matters": "Tracing helps attribute storage latency.",
      "affected_workflow": "Database write observability.",
      "evidence_refs": ["pkg/db/db.go"],
      "consequence_if_unresolved": "Slower root-cause analysis on DB slowdowns.",
      "recommended_solution": "Add OpenTelemetry span hooks around Save.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Faster latency diagnostics.",
      "user_value": 2,
      "engineering_impact": 2,
      "implementation_cost": 3,
      "technical_risk": 2,
      "confidence": 0.5
    },
    {
      "id": "model-ungrounded",
      "title": "Ungrounded boilerplate finding",
      "perspective": "architecture",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Nonexistent module lacks caching.",
      "why_it_matters": "Caching speeds things up.",
      "affected_workflow": "Imaginary workflow.",
      "evidence_refs": ["pkg/nonexistent/cache.go:1"],
      "consequence_if_unresolved": "Slower.",
      "recommended_solution": "Add cache.",
      "estimated_cost": "Low.",
      "expected_benefit": "Faster.",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.9
    },
    {
      "id": "model-denied-env",
      "title": "Denied path leak attempt",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Secret rotation.",
      "why_it_matters": "Security hygiene.",
      "affected_workflow": "Config loading.",
      "evidence_refs": [".env:1"],
      "consequence_if_unresolved": "Credential expiry.",
      "recommended_solution": "Rotate keys.",
      "estimated_cost": "Low.",
      "expected_benefit": "Safer keys.",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.9
    },
    {
      "id": "model-missing-field",
      "title": "Incomplete explanation fields",
      "perspective": "code_quality",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Docstrings.",
      "why_it_matters": "Readability.",
      "affected_workflow": "Maintenance.",
      "evidence_refs": ["pkg/api/api.go"],
      "consequence_if_unresolved": "Confusion.",
      "recommended_solution": "",
      "estimated_cost": "Low.",
      "expected_benefit": "Clarity.",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    }
  ],
  "evolution_risks": [
    {
      "id": "model-risk-valid",
      "title": "DB write contention risk at scale",
      "perspective": "reliability",
      "evolution_category": "concurrency",
      "epistemic_tier": "CONFIRMED",
      "what_is_missing": "Save lacks contention benchmarks and lock isolation tests.",
      "why_it_matters": "Write contention degrades throughput under concurrent callers.",
      "affected_workflow": "Concurrent persistence writes in pkg/db.",
      "evidence_refs": ["pkg/db/db.go:2"],
      "consequence_if_unresolved": "Latency spikes and write timeouts under load.",
      "recommended_solution": "Add concurrent write stress tests and evaluate connection pooling.",
      "estimated_cost": "Medium (1 day).",
      "expected_benefit": "Prevents concurrency bottlenecks before traffic grows.",
      "assumptions": ["Concurrent write volume grows 10x in production."],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 3,
      "confidence": 0.65
    },
    {
      "id": "model-risk-no-assumptions",
      "title": "Risk missing assumptions",
      "perspective": "architecture",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Horizontal sharding.",
      "why_it_matters": "Scale.",
      "affected_workflow": "Growth.",
      "evidence_refs": ["pkg/db/db.go"],
      "consequence_if_unresolved": "Limits.",
      "recommended_solution": "Shard.",
      "estimated_cost": "High.",
      "expected_benefit": "Scale.",
      "assumptions": [],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 4,
      "technical_risk": 4,
      "confidence": 0.5
    }
  ]
}` + "\n```"

	merged, err := MergeModelDiscovery(base, rawModelJSON, sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		t.Fatalf("MergeModelDiscovery: %v", err)
	}

	// Base must remain unmutated.
	if len(base.Opportunities) != 1 || base.Opportunities[0].ID != "static-db-1" {
		t.Fatalf("MergeModelDiscovery mutated caller base.Opportunities")
	}

	// Expected rejected: model-ungrounded, model-denied-env, model-missing-field, model-risk-no-assumptions = 4.
	if merged.RejectedCount != 4 {
		t.Fatalf("merged.RejectedCount = %d, want 4", merged.RejectedCount)
	}

	// Expected ranked opportunities: model-api-high (3.73) > static-db-1 (1.97) > model-speculative-ok (1.23).
	gotIDs := make([]string, len(merged.Opportunities))
	for i, o := range merged.Opportunities {
		gotIDs[i] = o.ID
	}
	wantIDs := []string{"model-api-high", "static-db-1", "model-speculative-ok"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("merged opportunity order = %v, want %v", gotIDs, wantIDs)
	}

	// Verify CONFIRMED -> INFERRED clamping and secret redaction on model-api-high.
	if merged.Opportunities[0].EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected CONFIRMED model opportunity to be clamped to INFERRED, got %q", merged.Opportunities[0].EpistemicTier)
	}
	if strings.Contains(merged.Opportunities[0].RecommendedSolution, secretTok) ||
		!strings.Contains(merged.Opportunities[0].RecommendedSolution, "[REDACTED_SECRET]") {
		t.Fatalf("expected secret in model recommendation to be redacted, got %q", merged.Opportunities[0].RecommendedSolution)
	}
	// Verify SPECULATIVE stayed SPECULATIVE (at most INFERRED).
	if merged.Opportunities[2].EpistemicTier != types.EpistemicSpeculative {
		t.Fatalf("expected SPECULATIVE model opportunity to remain SPECULATIVE, got %q", merged.Opportunities[2].EpistemicTier)
	}

	// Verify model risk clamped CONFIRMED -> SPECULATIVE.
	if len(merged.EvolutionRisks) != 1 || merged.EvolutionRisks[0].ID != "model-risk-valid" {
		t.Fatalf("merged.EvolutionRisks = %+v, want [model-risk-valid]", merged.EvolutionRisks)
	}
	if merged.EvolutionRisks[0].EpistemicTier != types.EpistemicSpeculative {
		t.Fatalf("expected CONFIRMED model evolution risk to be clamped to SPECULATIVE, got %q", merged.EvolutionRisks[0].EpistemicTier)
	}

	// Strict JSON error cases.
	for _, bad := range []string{
		"",
		"not json at all",
		`[]`,
		`{"unrelated": true}`,
		`{"opportunities": []} trailing`,
	} {
		if _, err := MergeModelDiscovery(base, bad, sb, g, DiscoverOptions{}); err == nil {
			t.Fatalf("expected error for malformed model JSON %q", bad)
		}
	}
}

func TestMergeModelDiscoveryDropsEvolutionRisksWhenDisabledF009(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":         "module example.com/noevo\n\ngo 1.24\n",
		"pkg/api/api.go": "package api\nfunc Serve() {}\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	baseOpp := makeValidTestOpportunity("pkg/api/api.go")
	baseOpp.ID = "static-api-1"
	baseOpp.Title = "Static API gap"
	baseRisk := makeValidTestOpportunity("pkg/api/api.go")
	baseRisk.ID = "base-risk-should-drop"
	baseRisk.EvolutionCategory = types.RiskScalability
	baseRisk.EpistemicTier = types.EpistemicSpeculative
	baseRisk.Assumptions = []string{"Traffic grows 10x"}

	base := DiscoverResult{
		Opportunities:    []types.DiscoveryOpportunity{baseOpp},
		EvolutionRisks:   []types.DiscoveryOpportunity{baseRisk},
		ClosureVerified:  true,
		InventoryDrifted: false,
	}

	rawModelJSON := `{
  "opportunities": [
    {
      "id": "model-opp-ok",
      "title": "Add request validation in pkg/api",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Serve lacks input validation.",
      "why_it_matters": "Invalid payloads trigger errors.",
      "affected_workflow": "API handling in pkg/api.",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Malformed input reaches core logic.",
      "recommended_solution": "Validate request fields at entry.",
      "estimated_cost": "Low",
      "expected_benefit": "Cleaner errors.",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    },
    {
      "id": "model-opp-smuggled-risk",
      "title": "Smuggled evolution risk under opportunities",
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Shared state lock partitioning.",
      "why_it_matters": "Contention under growth.",
      "affected_workflow": "Concurrent requests.",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Tail latency.",
      "recommended_solution": "Partition locks.",
      "estimated_cost": "Medium",
      "expected_benefit": "Higher throughput.",
      "assumptions": ["Concurrency rises 5x."],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.6
    }
  ],
  "evolution_risks": [
    {
      "id": "model-explicit-risk",
      "title": "Explicit evolution risk",
      "perspective": "reliability",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Rate limiting.",
      "why_it_matters": "Traffic spikes overload Serve.",
      "affected_workflow": "Public HTTP ingress.",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "OOM or cascading timeouts.",
      "recommended_solution": "Add token-bucket middleware.",
      "estimated_cost": "Medium",
      "expected_benefit": "Graceful load shedding.",
      "assumptions": ["Request volume spikes 20x."],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 3,
      "confidence": 0.6
    }
  ]
}`

	merged, err := MergeModelDiscovery(base, rawModelJSON, sb, g, DiscoverOptions{
		IncludeEvolutionRisks: false,
	})
	if err != nil {
		t.Fatalf("MergeModelDiscovery: %v", err)
	}
	if len(merged.EvolutionRisks) != 0 {
		t.Fatalf("expected zero EvolutionRisks when IncludeEvolutionRisks=false, got %+v", merged.EvolutionRisks)
	}
	for _, opp := range merged.Opportunities {
		if opp.ID == "model-opp-smuggled-risk" || opp.ID == "model-explicit-risk" || opp.EvolutionCategory != "" {
			t.Fatalf("evolution risk leaked into Opportunities when IncludeEvolutionRisks=false: %+v", opp)
		}
	}
	if len(merged.Opportunities) != 2 {
		t.Fatalf("expected 2 valid ordinary opportunities, got %d: %+v", len(merged.Opportunities), merged.Opportunities)
	}
	if merged.RejectedCount != 2 {
		t.Fatalf("expected RejectedCount=2 (1 smuggled + 1 explicit risk dropped), got %d", merged.RejectedCount)
	}
}

func TestOpportunitySevenFactorRankingActionTiersAndLowValuePruning(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/rank7\n\ngo 1.24\n",
		"pkg/core/core.go": `package core
func Core() int { return 1 }
`,
		"pkg/leaf/leaf.go": `package leaf
func Leaf() int { return 2 }
`,
		"pkg/s1/s1.go": `package s1
import "example.com/rank7/pkg/core"
func F1() int { return core.Core() }
`,
		"pkg/s2/s2.go": `package s2
import "example.com/rank7/pkg/core"
func F2() int { return core.Core() }
`,
		"pkg/s3/s3.go": `package s3
import "example.com/rank7/pkg/core"
func F3() int { return core.Core() }
`,
		"pkg/s4/s4.go": `package s4
import "example.com/rank7/pkg/core"
func F4() int { return core.Core() }
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// 1. All 7 factors monotonically influence ComputeOpportunityPriorityScore.
	base := ComputeOpportunityPriorityScore(3, 3, 2, 2, 3, 3, 0.75)
	if got := ComputeOpportunityPriorityScore(5, 3, 2, 2, 3, 3, 0.75); got <= base {
		t.Fatalf("higher UserValue did not increase score: %v <= %v", got, base)
	}
	if got := ComputeOpportunityPriorityScore(3, 5, 2, 2, 3, 3, 0.75); got <= base {
		t.Fatalf("higher EngineeringImpact did not increase score: %v <= %v", got, base)
	}
	if got := ComputeOpportunityPriorityScore(3, 3, 2, 2, 5, 3, 0.75); got <= base {
		t.Fatalf("higher DependencyImpact did not increase score: %v <= %v", got, base)
	}
	if got := ComputeOpportunityPriorityScore(3, 3, 2, 2, 3, 5, 0.75); got <= base {
		t.Fatalf("higher LongTermMaintenanceBenefit did not increase score: %v <= %v", got, base)
	}
	if got := ComputeOpportunityPriorityScore(3, 3, 2, 2, 3, 3, 0.95); got <= base {
		t.Fatalf("higher Confidence did not increase score: %v <= %v", got, base)
	}
	if got := ComputeOpportunityPriorityScore(3, 3, 5, 2, 3, 3, 0.75); got >= base {
		t.Fatalf("higher ImplementationCost did not decrease score: %v >= %v", got, base)
	}
	if got := ComputeOpportunityPriorityScore(3, 3, 2, 5, 3, 3, 0.75); got >= base {
		t.Fatalf("higher TechnicalRisk did not decrease score: %v >= %v", got, base)
	}

	// 2. DependencyImpact scales from Knowledge Graph reverse importers (pkg/core imported by 4 modules vs pkg/leaf by 0).
	coreOpp := makeValidTestOpportunity("pkg/core/core.go")
	coreOpp.ID = "core-opt"
	coreOpp.Title = "Improve core contract"
	leafOpp := makeValidTestOpportunity("pkg/leaf/leaf.go")
	leafOpp.ID = "leaf-opt"
	leafOpp.Title = "Improve leaf helper"

	valCore, err := ValidateOpportunity(sb, g, coreOpp)
	if err != nil {
		t.Fatalf("ValidateOpportunity(core): %v", err)
	}
	valLeaf, err := ValidateOpportunity(sb, g, leafOpp)
	if err != nil {
		t.Fatalf("ValidateOpportunity(leaf): %v", err)
	}
	if valCore.DependencyImpact <= valLeaf.DependencyImpact {
		t.Fatalf("expected core DependencyImpact (%d) > leaf DependencyImpact (%d)", valCore.DependencyImpact, valLeaf.DependencyImpact)
	}
	if valCore.PriorityScore <= valLeaf.PriorityScore {
		t.Fatalf("expected core PriorityScore (%v) > leaf PriorityScore (%v)", valCore.PriorityScore, valLeaf.PriorityScore)
	}

	// 3. ActionTier separation: mandatory_correction ALWAYS ranks ahead of optional_improvement and speculative_idea.
	mandatory := makeValidTestOpportunity("pkg/leaf/leaf.go")
	mandatory.ID = "mandatory-defect"
	mandatory.Title = "Confirmed defect in leaf"
	mandatory.EpistemicTier = types.EpistemicConfirmed
	mandatory.Classification = types.DiscoveryConfirmedDefect
	mandatory.UserValue, mandatory.EngineeringImpact, mandatory.ImplementationCost, mandatory.TechnicalRisk, mandatory.Confidence = 3, 3, 3, 3, 0.75

	optionalHigh := makeValidTestOpportunity("pkg/core/core.go")
	optionalHigh.ID = "optional-high"
	optionalHigh.Title = "High-value optional enhancement"
	optionalHigh.Classification = types.DiscoveryStronglySupportedOpportunity
	optionalHigh.UserValue, optionalHigh.EngineeringImpact, optionalHigh.ImplementationCost, optionalHigh.TechnicalRisk, optionalHigh.Confidence = 5, 5, 1, 1, 1.0

	speculative := makeValidTestOpportunity("pkg/leaf/leaf.go")
	speculative.ID = "spec-idea-1"
	speculative.Title = "Speculative future idea"
	speculative.EpistemicTier = types.EpistemicSpeculative
	speculative.Classification = types.DiscoverySpeculativeFutureIdea
	speculative.UserValue, speculative.EngineeringImpact, speculative.ImplementationCost, speculative.TechnicalRisk, speculative.Confidence = 4, 4, 1, 1, 0.8

	ranked, rej := ValidateAndRankOpportunities(sb, g, []types.DiscoveryOpportunity{speculative, optionalHigh, mandatory}, 10)
	if rej != 0 || len(ranked) != 3 {
		t.Fatalf("ranked len=%d rej=%d, want 3/0", len(ranked), rej)
	}
	if ranked[0].ID != "mandatory-defect" || ranked[0].ActionTier != types.ActionTierMandatoryCorrection {
		t.Fatalf("expected mandatory correction ranked first, got %+v", ranked[0])
	}
	if ranked[1].ID != "optional-high" || ranked[1].ActionTier != types.ActionTierOptionalImprovement {
		t.Fatalf("expected optional improvement ranked second, got %+v", ranked[1])
	}
	if ranked[2].ID != "spec-idea-1" || ranked[2].ActionTier != types.ActionTierSpeculativeIdea {
		t.Fatalf("expected speculative idea ranked third, got %+v", ranked[2])
	}

	// 4. Low-value noise pruning drops low-confidence filler and excess speculative items while NEVER pruning mandatory corrections.
	lowNoiseOpt := makeValidTestOpportunity("pkg/leaf/leaf.go")
	lowNoiseOpt.ID = "noise-opt"
	lowNoiseOpt.Title = "Low value noise"
	lowNoiseOpt.Classification = types.DiscoveryInferredOpportunity
	lowNoiseOpt.EpistemicTier = types.EpistemicInferred
	lowNoiseOpt.UserValue, lowNoiseOpt.EngineeringImpact, lowNoiseOpt.ImplementationCost, lowNoiseOpt.TechnicalRisk, lowNoiseOpt.Confidence = 1, 1, 5, 5, 0.30
	lowNoiseOptVal, err := ValidateOpportunity(sb, g, lowNoiseOpt)
	if err != nil {
		t.Fatalf("ValidateOpportunity(noise): %v", err)
	}
	pool := []types.DiscoveryOpportunity{ranked[0], ranked[1], lowNoiseOptVal}
	for i := 0; i < 6; i++ {
		sp := speculative
		sp.ID = fmt.Sprintf("spec-filler-%d", i)
		sp.Title = fmt.Sprintf("Speculative filler #%d", i)
		spVal, serr := ValidateOpportunity(sb, g, sp)
		if serr != nil {
			t.Fatalf("ValidateOpportunity(spec %d): %v", i, serr)
		}
		pool = append(pool, spVal)
	}
	kept, pruned := PruneLowValueOpportunities(pool, 8)
	if pruned < 5 {
		t.Fatalf("expected >=5 pruned items (1 low-value noise + 4 excess speculative), got pruned=%d kept=%d", pruned, len(kept))
	}
	summary := BuildDiscoveryRankingSummary(kept, nil, pruned)
	if summary.MandatoryCorrections != 1 || summary.OptionalImprovements != 1 || summary.SpeculativeIdeas != 2 || summary.PrunedLowValueCount != pruned {
		t.Fatalf("unexpected ranking summary: %+v", summary)
	}
}

func TestDiscoverySignalsApiLayerLeakAndLifecycleTeardown(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/signals\n\ngo 1.24\n",
		"pkg/api/constants.go": `package api
const Topic = "events"
`,
		"pkg/domain/order.go": `package domain
import "example.com/signals/pkg/api"
func EventTopic() string { return api.Topic }
`,
		// (a) Python boolean-only connect() -> ZERO lifecycle finding.
		"worker/bool_only_client.py": `class BoolOnlyClient:
    def connect(self):
        self.connected = True
        return True
`,
		// (b) Python real resource + "# close later" comment -> EMITS lifecycle finding.
		"worker/sock_comment_client.py": `import socket

class SockCommentClient:
    def connect(self):
        # close later
        self._sock = socket.create_connection(("127.0.0.1", 8080))
        return self._sock
`,
		// (c) Python class with real resource connect() + separate unrelated class with close() -> EMITS finding.
		"worker/split_classes.py": `import socket

class LeakyClient:
    def connect(self):
        self._sock = socket.create_connection(("127.0.0.1", 8080))

class UnrelatedCleaner:
    def close(self):
        return None
`,
		// (d) Python class with real resource connect() AND close() -> ZERO finding.
		"worker/clean_client.py": `import socket

class CleanClient:
    def connect(self):
        self._sock = socket.create_connection(("127.0.0.1", 8080))
        return True
    def close(self):
        self._sock.close()
`,
		// (e) JS bare connect("db") call site -> ZERO finding; export async function connect() -> EMITS finding.
		"web/call_only.js": `connect("db");
`,
		"web/net_client.js": `import net from "net";
// close later
export async function connect() {
  const s = net.connect(80);
  return s;
}
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "signals-arch-test",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	res, err := RunDiscovery(sb, g, DiscoverOptions{
		Perspectives:     []types.DiscoveryPerspective{types.PerspectiveArchitecture},
		MaxOpportunities: 20,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}
	var sawLayerLeak, sawBoolFalsePos, sawSockComment, sawSplitClasses, sawCleanFalsePos, sawJSCallFalsePos, sawJSDecl bool
	for _, opp := range res.Opportunities {
		if strings.Contains(opp.ID, "layer_leak:pkg/domain->pkg/api") {
			sawLayerLeak = true
		}
		if strings.Contains(opp.ID, "lifecycle_teardown:worker/bool_only_client.py") {
			sawBoolFalsePos = true
		}
		if strings.Contains(opp.ID, "lifecycle_teardown:worker/sock_comment_client.py") {
			sawSockComment = true
		}
		if strings.Contains(opp.ID, "lifecycle_teardown:worker/split_classes.py") {
			sawSplitClasses = true
		}
		if strings.Contains(opp.ID, "lifecycle_teardown:worker/clean_client.py") {
			sawCleanFalsePos = true
		}
		if strings.Contains(opp.ID, "lifecycle_teardown:web/call_only.js") {
			sawJSCallFalsePos = true
		}
		if strings.Contains(opp.ID, "lifecycle_teardown:web/net_client.js") {
			sawJSDecl = true
		}
	}
	if !sawLayerLeak {
		t.Fatalf("expected pkg/domain -> pkg/api layer leak finding, got %+v", res.Opportunities)
	}
	if sawBoolFalsePos {
		t.Fatalf("did not expect lifecycle_teardown finding on boolean-only worker/bool_only_client.py, got %+v", res.Opportunities)
	}
	if !sawSockComment {
		t.Fatalf("expected lifecycle_teardown finding on worker/sock_comment_client.py despite '# close later' comment, got %+v", res.Opportunities)
	}
	if !sawSplitClasses {
		t.Fatalf("expected lifecycle_teardown finding on worker/split_classes.py when close() is on an unrelated class, got %+v", res.Opportunities)
	}
	if sawCleanFalsePos {
		t.Fatalf("did not expect lifecycle_teardown finding on worker/clean_client.py which implements close()")
	}
	if sawJSCallFalsePos {
		t.Fatalf("did not expect lifecycle_teardown finding on bare JS call site web/call_only.js, got %+v", res.Opportunities)
	}
	if !sawJSDecl {
		t.Fatalf("expected lifecycle_teardown finding on export async function connect() in web/net_client.js, got %+v", res.Opportunities)
	}
}

func TestPruneLowValueEvolutionRisksAndZeroDependencyRisk(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/zerodep\n\ngo 1.24\n",
		"pkg/app/app.go": `package app
func Run() int { return 1 }
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "zero-dep-prune-test",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	staticRes, err := RunDiscovery(sb, g, DiscoverOptions{
		Perspectives:          []types.DiscoveryPerspective{types.PerspectiveArchitecture},
		IncludeEvolutionRisks: true,
		MaxOpportunities:      20,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}
	for _, risk := range staticRes.EvolutionRisks {
		if risk.ID == "risk:dependency_growth:workspace" || risk.EvolutionCategory == types.RiskDependencyGrowth {
			t.Fatalf("did not expect bogus dependency_growth risk on zero-dependency go.mod: %+v", risk)
		}
	}

	rawModelJSON := `{
  "opportunities": [],
  "evolution_risks": [
    {
      "id": "risk:low-filler",
      "title": "Low-value speculative filler risk",
      "perspective": "architecture",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Minor speculative scalability note.",
      "why_it_matters": "Low likelihood future edge case.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:2"],
      "consequence_if_unresolved": "Negligible impact.",
      "recommended_solution": "Defer until needed.",
      "estimated_cost": "High (5 days).",
      "expected_benefit": "Minimal gain.",
      "assumptions": ["Unlikely future traffic spike"],
      "user_value": 1,
      "engineering_impact": 1,
      "implementation_cost": 5,
      "technical_risk": 5,
      "confidence": 0.1
    },
    {
      "id": "risk:high-value",
      "title": "Substantive concurrency evolution risk",
      "perspective": "architecture",
      "evolution_category": "concurrency",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Shared state synchronization plan.",
      "why_it_matters": "Future parallel callers could race.",
      "affected_workflow": "App execution.",
      "evidence_refs": ["pkg/app/app.go:2"],
      "consequence_if_unresolved": "Data races under concurrency.",
      "recommended_solution": "Isolate mutable state behind mutex or worker.",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Prevents future race bugs.",
      "assumptions": ["Concurrent callers will be introduced"],
      "user_value": 4,
      "engineering_impact": 5,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.8
    }
  ]
}`

	merged, err := MergeModelDiscovery(staticRes, rawModelJSON, sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      10,
	})
	if err != nil {
		t.Fatalf("MergeModelDiscovery: %v", err)
	}
	if merged.Summary == nil || merged.Summary.PrunedLowValueCount < 1 {
		t.Fatalf("expected Summary.PrunedLowValueCount >= 1 after pruning low-value evolution risk, got %+v", merged.Summary)
	}
	var sawHigh bool
	for _, risk := range merged.EvolutionRisks {
		if risk.Title == "Low-value speculative filler risk" {
			t.Fatalf("low-value evolution risk should have been pruned: %+v", risk)
		}
		if risk.Title == "Substantive concurrency evolution risk" {
			sawHigh = true
		}
	}
	if !sawHigh {
		t.Fatalf("expected substantive evolution risk to be preserved, got %+v", merged.EvolutionRisks)
	}
}
