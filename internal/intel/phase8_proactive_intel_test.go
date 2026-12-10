package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestPhase8FourBucketTaxonomyLegacyCompatAndRankingPrecedence(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/buckets\n\ngo 1.24\n",
		"pkg/core/core.go": `package core
type Account struct { ID string }
func CreateAccount(id string) Account { return Account{ID: id} }
func GetAccount(id string) Account { return Account{ID: id} }
func UpdateAccount(id string) Account { return Account{ID: id} }
`,
		"cmd/app/main.go": `package main
import "os"
func main() { _ = os.Args }
`,
		"README.md": `# App
- Validate order quota
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Verify RecommendationBucketForOpportunity across all 4 buckets and legacy ActionTier parity.
	mand := makeValidTestOpportunity("pkg/core/core.go")
	mand.ID = "mand-defect"
	mand.Title = "Mandatory defect lower raw score"
	mand.EpistemicTier = types.EpistemicConfirmed
	mand.Classification = types.DiscoveryConfirmedDefect
	mand.UserValue, mand.EngineeringImpact, mand.ImplementationCost, mand.TechnicalRisk, mand.Confidence = 2, 2, 4, 4, 0.7

	valImp := makeValidTestOpportunity("pkg/core/core.go")
	valImp.ID = "val-imp"
	valImp.Title = "Valuable engineering improvement lower raw score"
	valImp.Perspective = types.PerspectiveReliability
	valImp.Classification = types.DiscoveryStronglySupportedOpportunity
	valImp.UserValue, valImp.EngineeringImpact, valImp.ImplementationCost, valImp.TechnicalRisk, valImp.Confidence = 3, 3, 3, 2, 0.6

	prodUX := makeValidTestOpportunity("cmd/app/main.go")
	prodUX.ID = "prod-ux"
	prodUX.Title = "UX feature extension higher raw score"
	prodUX.Perspective = types.PerspectiveUserExperience
	prodUX.Classification = types.DiscoveryInferredOpportunity
	prodUX.UserValue, prodUX.EngineeringImpact, prodUX.ImplementationCost, prodUX.TechnicalRisk, prodUX.Confidence = 5, 5, 1, 1, 1.0

	prodOpp := makeValidTestOpportunity("pkg/core/core.go")
	prodOpp.ID = "prod-opp"
	prodOpp.Title = "Product opportunity high raw score"
	prodOpp.Perspective = types.PerspectiveProductOpportunities
	prodOpp.Classification = types.DiscoveryInferredOpportunity
	prodOpp.UserValue, prodOpp.EngineeringImpact, prodOpp.ImplementationCost, prodOpp.TechnicalRisk, prodOpp.Confidence = 5, 5, 1, 1, 0.95

	specIdea := makeValidTestOpportunity("pkg/core/core.go")
	specIdea.ID = "spec-idea"
	specIdea.Title = "Speculative future idea"
	specIdea.EpistemicTier = types.EpistemicSpeculative
	specIdea.Classification = types.DiscoverySpeculativeFutureIdea
	specIdea.UserValue, specIdea.EngineeringImpact, specIdea.ImplementationCost, specIdea.TechnicalRisk, specIdea.Confidence = 5, 5, 1, 1, 1.0

	ranked, rej := ValidateAndRankOpportunities(sb, g, []types.DiscoveryOpportunity{
		specIdea, prodOpp, prodUX, valImp, mand,
	}, 20)
	if rej != 0 || len(ranked) != 5 {
		t.Fatalf("ranked len=%d rej=%d, want 5/0", len(ranked), rej)
	}

	gotIDs := make([]string, len(ranked))
	for i, it := range ranked {
		gotIDs[i] = it.ID
	}
	wantIDs := []string{"mand-defect", "val-imp", "prod-ux", "prod-opp", "spec-idea"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("4-bucket precedence failed: got order %v, want %v", gotIDs, wantIDs)
	}

	if ranked[0].Bucket != types.BucketMandatoryCorrection || ranked[0].ActionTier != types.ActionTierMandatoryCorrection {
		t.Fatalf("unexpected bucket/tier for mand: %+v", ranked[0])
	}
	if ranked[1].Bucket != types.BucketValuableImprovement || ranked[1].ActionTier != types.ActionTierOptionalImprovement {
		t.Fatalf("unexpected bucket/tier for valImp: %+v", ranked[1])
	}
	if ranked[2].Bucket != types.BucketProductOpportunity || ranked[2].ActionTier != types.ActionTierOptionalImprovement {
		t.Fatalf("unexpected bucket/tier for UX extension: %+v", ranked[2])
	}
	if ranked[3].Bucket != types.BucketProductOpportunity || ranked[3].ActionTier != types.ActionTierOptionalImprovement {
		t.Fatalf("unexpected bucket/tier for ProductOpportunities: %+v", ranked[3])
	}
	if ranked[4].Bucket != types.BucketSpeculativeIdea || ranked[4].ActionTier != types.ActionTierSpeculativeIdea {
		t.Fatalf("unexpected bucket/tier for specIdea: %+v", ranked[4])
	}

	// UX/Product confirmed defect or required omission still promotes to mandatory_correction.
	uxOmission := types.DiscoveryOpportunity{
		Perspective:    types.PerspectiveUserExperience,
		Classification: types.DiscoveryRequiredOmission,
		EpistemicTier:  types.EpistemicStronglySupported,
	}
	if got := RecommendationBucketForOpportunity(uxOmission); got != types.BucketMandatoryCorrection {
		t.Fatalf("UX required omission must map to mandatory_correction, got %q", got)
	}

	sum := BuildDiscoveryRankingSummary(ranked, nil, 0)
	if sum.MandatoryCorrections != 1 ||
		sum.ValuableImprovements != 1 ||
		sum.ProductOpportunities != 2 ||
		sum.SpeculativeIdeas != 1 ||
		sum.OptionalImprovements != 3 ||
		sum.OptionalImprovements != sum.ValuableImprovements+sum.ProductOpportunities {
		t.Fatalf("unexpected 4-bucket DiscoveryRankingSummary (OptionalImprovements must equal Valuable+Product): %+v", sum)
	}

	// Verify RunDiscovery returns 4-bucket summary and all 9 fields on static items.
	res, err := RunDiscovery(sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      50,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}
	if res.Summary == nil || res.Summary.OptionalImprovements != res.Summary.ValuableImprovements+res.Summary.ProductOpportunities {
		t.Fatalf("RunDiscovery Summary legacy invariant broken: %+v", res.Summary)
	}
	for _, opp := range append(append([]types.DiscoveryOpportunity{}, res.Opportunities...), res.EvolutionRisks...) {
		assertNineRecommendationFieldsPopulated(t, opp.ID, opp.Problem, opp.EvidenceRefs, opp.ImpactScope,
			opp.WhyWorthHandling, opp.RecommendedSolution, opp.Alternatives, opp.ImplementationCost,
			opp.EstimatedCost, opp.PotentialSideEffects, opp.VerificationMethod)
		if !opp.Bucket.IsValid() {
			t.Fatalf("opportunity %s missing valid RecommendationBucket: %+v", opp.ID, opp)
		}
	}
}

func assertNineRecommendationFieldsPopulated(
	t *testing.T,
	id string,
	problem string,
	evidenceRefs []string,
	impactScope string,
	whyWorthHandling string,
	recommendedSolution string,
	alternatives []string,
	implCost int,
	estimatedCost string,
	potentialSideEffects []string,
	verificationMethod string,
) {
	t.Helper()
	if strings.TrimSpace(problem) == "" {
		t.Fatalf("%s missing Problem", id)
	}
	if len(evidenceRefs) == 0 {
		t.Fatalf("%s missing EvidenceRefs", id)
	}
	if strings.TrimSpace(impactScope) == "" {
		t.Fatalf("%s missing ImpactScope", id)
	}
	if strings.TrimSpace(whyWorthHandling) == "" {
		t.Fatalf("%s missing WhyWorthHandling", id)
	}
	if strings.TrimSpace(recommendedSolution) == "" {
		t.Fatalf("%s missing RecommendedSolution/RecommendedAction", id)
	}
	if len(alternatives) == 0 {
		t.Fatalf("%s missing Alternatives", id)
	}
	if implCost < 1 || implCost > 5 || strings.TrimSpace(estimatedCost) == "" {
		t.Fatalf("%s invalid ImplementationCost=%d / EstimatedCost=%q", id, implCost, estimatedCost)
	}
	if len(potentialSideEffects) == 0 {
		t.Fatalf("%s missing PotentialSideEffects", id)
	}
	if strings.TrimSpace(verificationMethod) == "" {
		t.Fatalf("%s missing VerificationMethod", id)
	}
}

func TestPhase8NineFieldsPromptParsingAndFillerRejection(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":         "module example.com/modelparse\n\ngo 1.24\n",
		"pkg/api/api.go": "package api\nfunc Handle() error { return nil }\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// 1. ValidateDiscoveryOpportunity enforces non-empty non-filler Alternatives, PotentialSideEffects,
	//    and VerificationMethod on model_inference Mandatory/Valuable/Product items.
	validModel := makeValidTestOpportunity("pkg/api/api.go")
	validModel.SourceKind = "model_inference"
	validModel.Bucket = types.BucketValuableImprovement
	validModel.Problem = "Handle ignores cancellation deadlines on upstream RPCs."
	validModel.ImpactScope = "Modules: pkg/api | Workflow: request handling"
	validModel.WhyWorthHandling = "Prevents hung goroutines when upstreams stall."
	validModel.Alternatives = []string{"Pass caller context deadline directly", "Wrap RPC with circuit breaker"}
	validModel.PotentialSideEffects = []string{"Timed-out callers receive explicit deadline errors"}
	validModel.VerificationMethod = "Add context-cancel test in pkg/api and run go test -race ./pkg/api"

	gotVal, err := ValidateDiscoveryOpportunity(sb, g, validModel)
	if err != nil {
		t.Fatalf("expected valid Phase 8 model opportunity to pass: %v", err)
	}
	if gotVal.Bucket != types.BucketValuableImprovement || gotVal.ActionTier != types.ActionTierOptionalImprovement {
		t.Fatalf("unexpected bucket/tier on validated model opp: %+v", gotVal)
	}

	for _, tc := range []struct {
		name   string
		mutate func(o *types.DiscoveryOpportunity)
	}{
		{name: "missing_alternatives", mutate: func(o *types.DiscoveryOpportunity) { o.Alternatives = nil }},
		{name: "filler_alternatives", mutate: func(o *types.DiscoveryOpportunity) { o.Alternatives = []string{"TODO"} }},
		{name: "missing_side_effects", mutate: func(o *types.DiscoveryOpportunity) { o.PotentialSideEffects = nil }},
		{name: "filler_side_effects", mutate: func(o *types.DiscoveryOpportunity) { o.PotentialSideEffects = []string{"no side effects"} }},
		{name: "missing_verification", mutate: func(o *types.DiscoveryOpportunity) { o.VerificationMethod = "" }},
		{name: "filler_verification", mutate: func(o *types.DiscoveryOpportunity) { o.VerificationMethod = "run tests" }},
		{name: "na_problem", mutate: func(o *types.DiscoveryOpportunity) { o.Problem = "N/A" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := types.CloneDiscoveryOpportunity(validModel)
			tc.mutate(&bad)
			if _, err := ValidateDiscoveryOpportunity(sb, g, bad); err == nil {
				t.Fatalf("expected ValidateDiscoveryOpportunity to reject %s", tc.name)
			}
		})
	}

	// 2. ParseDiscoveryModelResponse parses all Phase 8 fields and rejects filler / incomplete proposals.
	validJSON := `{
  "opportunities": [
    {
      "id": "m-p8-good",
      "title": "Add deadline propagation in pkg/api/api.go",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "problem": "Handle lacks context timeout propagation",
      "what_is_missing": "Context timeout handling in Handle",
      "why_it_matters": "Hung requests tie up worker pools",
      "impact_scope": "pkg/api",
      "affected_workflow": "API handling",
      "why_worth_handling": "Bounds tail latency and prevents worker starvation",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Upstream hangs cascade to timeouts",
      "recommended_solution": "Accept ctx context.Context and enforce request timeout",
      "alternatives": ["Use http.TimeoutHandler wrapper", "Accept explicit ctx parameter"],
      "estimated_cost": "Low (<0.5 day)",
      "expected_benefit": "Bounded request duration",
      "potential_side_effects": ["Long-running requests must configure explicit budgets"],
      "verification_method": "Run go test -race ./pkg/api with deadline exceeded fixture",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 1,
      "confidence": 0.85
    }
  ],
  "evolution_risks": []
}`
	parsedOpps, _, err := ParseDiscoveryModelResponse(validJSON)
	if err != nil || len(parsedOpps) != 1 {
		t.Fatalf("ParseDiscoveryModelResponse valid failed: err=%v opps=%+v", err, parsedOpps)
	}
	if parsedOpps[0].Bucket != types.BucketValuableImprovement || len(parsedOpps[0].Alternatives) != 2 ||
		len(parsedOpps[0].PotentialSideEffects) != 1 || parsedOpps[0].VerificationMethod == "" {
		t.Fatalf("ParseDiscoveryModelResponse did not preserve Phase 8 fields: %+v", parsedOpps[0])
	}

	for _, badRaw := range []string{
		`{"opportunities":[{"id":"bad-1","title":"X","perspective":"reliability","recommendation_bucket":"valuable_improvement","epistemic_tier":"INFERRED","what_is_missing":"Missing check","why_it_matters":"Impact","affected_workflow":"api","evidence_refs":["pkg/api/api.go"],"consequence_if_unresolved":"Risk","recommended_solution":"Fix it","estimated_cost":"Low","expected_benefit":"Better","alternatives":["Keep current"],"potential_side_effects":["none"],"verification_method":"go test -race ./pkg/api","user_value":3,"engineering_impact":3,"implementation_cost":1,"technical_risk":1,"confidence":0.8}]}`,
		`{"opportunities":[{"id":"bad-2","title":"X","perspective":"product_opportunities","recommendation_bucket":"product_opportunity","epistemic_tier":"INFERRED","what_is_missing":"Missing CLI flag","why_it_matters":"UX","affected_workflow":"cli","evidence_refs":["pkg/api/api.go"],"consequence_if_unresolved":"Friction","recommended_solution":"Add flag","estimated_cost":"Low","expected_benefit":"Easier usage","alternatives":[],"potential_side_effects":["New public flag contract"],"verification_method":"Run CLI test for new flag","user_value":3,"engineering_impact":3,"implementation_cost":1,"technical_risk":1,"confidence":0.8}]}`,
		`{"opportunities":[{"id":"bad-3","title":"X","perspective":"reliability","recommendation_bucket":"bogus_bucket","epistemic_tier":"INFERRED","what_is_missing":"Missing check","why_it_matters":"Impact","affected_workflow":"api","evidence_refs":["pkg/api/api.go"],"consequence_if_unresolved":"Risk","recommended_solution":"Fix it","estimated_cost":"Low","expected_benefit":"Better","alternatives":["Opt A"],"potential_side_effects":["Extra check"],"verification_method":"go test ./pkg/api","user_value":3,"engineering_impact":3,"implementation_cost":1,"technical_risk":1,"confidence":0.8}]}`,
	} {
		if _, _, err := ParseDiscoveryModelResponse(badRaw); err == nil {
			t.Fatalf("expected ParseDiscoveryModelResponse to reject payload: %s", badRaw)
		}
	}

	// 3. MergeModelDiscovery counts Phase 8 filler/missing proposals in RejectedCount while keeping valid ones.
	mixedJSON := `{
  "opportunities": [
    {
      "id": "m-good",
      "title": "Add deadline check in pkg/api",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "problem": "Missing context deadline",
      "what_is_missing": "Missing context deadline",
      "why_it_matters": "Prevents stalled handlers",
      "impact_scope": "pkg/api",
      "affected_workflow": "API handler",
      "why_worth_handling": "Improves reliability under upstream stalls",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Hung goroutines",
      "recommended_solution": "Enforce ctx.Done() check",
      "alternatives": ["Wrap via http.TimeoutHandler", "Check ctx.Done inside Handle"],
      "estimated_cost": "Low (0.5 day)",
      "expected_benefit": "Bounded latency",
      "potential_side_effects": ["Canceled callers receive deadline exceeded errors"],
      "verification_method": "Run go test -race ./pkg/api with deadline fixture",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.85
    },
    {
      "id": "m-filler-reject",
      "title": "Filler proposal",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Something missing",
      "why_it_matters": "Important for service",
      "affected_workflow": "API handler",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Issues occur",
      "recommended_solution": "Improve handler robustness",
      "alternatives": ["N/A"],
      "estimated_cost": "Low",
      "expected_benefit": "Robustness",
      "potential_side_effects": ["no side effects"],
      "verification_method": "TBD",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    }
  ]
}`
	merged, err := MergeModelDiscovery(DiscoverResult{}, mixedJSON, sb, g, DiscoverOptions{})
	if err != nil {
		t.Fatalf("MergeModelDiscovery: %v", err)
	}
	if merged.RejectedCount != 1 || len(merged.Opportunities) != 1 || merged.Opportunities[0].ID != "m-good" {
		t.Fatalf("expected 1 valid + 1 rejected filler proposal, got rejected=%d opps=%+v", merged.RejectedCount, merged.Opportunities)
	}
}

func TestPhase8PromptFeedbackMemorySuppressionRootCausesAndRepeatedRollbacks(t *testing.T) {
	ws := t.TempDir()
	secretRej := "ghp_secretRejectToken1234567890"
	secretAcc := "sk-projSecretAcceptToken1234567890"
	secretFail := "AIzaSySecretFailureKey123456789012345"

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/mem8\n\ngo 1.24\n",
		"billing/charge.go": `package billing
type Store interface{ Save(id string) error }
func Charge(s Store, id string) {
	_ = s.Save(id)
}
`,
		"billing/refund.go": `package billing
func Refund(id string) error { return nil }
`,
		"core/app.go": `package core
func Run() int { return 1 }
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Build prompt with BOTH RejectionMemory (with reasons) and AcceptedMemory (with rationale + acceptance reason + reverted status).
	staticRes, err := RunDiscovery(sb, g, DiscoverOptions{IncludeEvolutionRisks: true})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}
	if len(staticRes.EvolutionRisks) == 0 {
		t.Fatalf("precondition: expected at least one static evolution risk")
	}

	rejOpp := types.DiscoveryOpportunity{
		ID:                  "disc:cache:billing",
		Title:               "Add distributed Redis cache",
		RecommendedSolution: "Cache charge reads in Redis cluster",
		EvidenceRefs:        []string{"billing/charge.go"},
	}
	accOpp := types.DiscoveryOpportunity{
		ID:                  "disc:idemp:billing",
		Title:               "Add idempotency keys",
		RecommendedSolution: "Store idempotency key alongside payment ledger",
		EvidenceRefs:        []string{"billing/charge.go"},
	}

	rejMem := []types.RejectionMemoryEntry{
		{
			DecisionID:           "dec_rej_1",
			Outcome:              string(types.DecisionReject),
			SafePaths:            []string{"billing/charge.go"},
			RejectedAlternatives: []string{RecommendationRejectionKey(rejOpp)},
			RejectedAlternativeReasons: map[string]string{
				RecommendationRejectionKey(rejOpp): "Redis cluster violates zero-external-broker constraint " + secretRej,
			},
			FreshnessVerified: true,
		},
	}
	accMem := []types.AcceptedMemoryEntry{
		{
			DecisionID:              "dec_acc_1",
			Outcome:                 string(types.DecisionAccept),
			SafePaths:               []string{"billing/charge.go"},
			AcceptedRecommendations: []string{RecommendationRejectionKey(accOpp)},
			Rationale:               "Ledger-colocated idempotency prevents split-brain writes " + secretAcc,
			AcceptanceReason:        "Preserves atomic SQLite transactions without extra infra",
			LatestTaskStatus:        string(types.TaskVerified),
			FreshnessVerified:       true,
		},
		{
			DecisionID:              "dec_acc_reverted",
			Outcome:                 string(types.DecisionAccept),
			SafePaths:               []string{"billing/refund.go"},
			AcceptedRecommendations: []string{"Async refund queue"},
			Reverted:                true,
			RevertedReason:          "Rollback triggered after deadlock",
		},
	}

	sysPrompt, userPrompt := BuildDiscoveryModelPrompt(g, staticRes, DiscoverOptions{
		IncludeEvolutionRisks: true,
		RejectionMemory:       rejMem,
		AcceptedMemory:        accMem,
	})
	combined := sysPrompt + "\n" + userPrompt
	for _, forbidden := range []string{secretRej, secretAcc} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("secret %q leaked into BuildDiscoveryModelPrompt output", forbidden)
		}
	}
	for _, want := range []string{
		"recommendation_bucket",
		"potential_side_effects",
		"verification_method",
		"Redis cluster violates zero-external-broker constraint",
		"Prior Accepted Decisions & Outcomes",
		"Ledger-colocated idempotency prevents split-brain writes",
		"Preserves atomic SQLite transactions without extra infra",
		"live workspace code & latest requirements always take precedence",
		"Rollback triggered after deadlock",
	} {
		if !strings.Contains(combined, want) {
			t.Errorf("BuildDiscoveryModelPrompt missing %q", want)
		}
	}

	// Verify ApplyDecisionFeedback populates AcceptanceReason on suppressed_by_accepted_decision.
	keptFB, supFB := ApplyDecisionFeedback([]types.DiscoveryOpportunity{rejOpp, accOpp}, rejMem, accMem)
	if len(keptFB) != 0 || len(supFB) != 2 {
		t.Fatalf("expected both opps suppressed, kept=%d sup=%+v", len(keptFB), supFB)
	}
	var sawAccReason, sawRejReason bool
	for _, s := range supFB {
		if s.Reason == "suppressed_by_accepted_decision" {
			sawAccReason = true
			if !strings.Contains(s.AcceptanceReason, "atomic SQLite transactions") {
				t.Fatalf("expected AcceptanceReason populated on suppressed accepted recommendation, got %+v", s)
			}
		}
		if s.Reason == "suppressed_by_verified_unchanged_rejection" {
			sawRejReason = true
			if !strings.Contains(s.RejectionReason, "zero-external-broker") || strings.Contains(s.RejectionReason, secretRej) {
				t.Fatalf("expected redacted RejectionReason, got %+v", s)
			}
		}
	}
	if !sawAccReason || !sawRejReason {
		t.Fatalf("missing expected suppression reasons: %+v", supFB)
	}

	// Build CrossSessionRefs with FindingEnrichment.RootCause, Category, and RollbackCount >= 2 + LastFailureSummary.
	now := time.Now().UTC()
	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "F-RC1",
			StatusOrOutcome: "CONFIRMED",
			Severity:        "HIGH",
			RawPaths:        []string{"billing/charge.go"},
			Finding: &types.FindingEnrichment{
				FindingID: "F-RC1",
				Category:  types.CategoryReliability,
				RootCause: "  Missing   Idempotency Key Guard  ",
			},
			RecordedAt: now,
		},
		{
			Kind:            "finding",
			SourceAuditID:   "aud_2",
			CanonicalID:     "F-RC2",
			StatusOrOutcome: "CONFIRMED",
			Severity:        "HIGH",
			RawPaths:        []string{"billing/refund.go"},
			Finding: &types.FindingEnrichment{
				FindingID: "F-RC2",
				Category:  types.CategoryReliability,
				RootCause: "missing idempotency key guard.",
			},
			RecordedAt: now,
		},
		{
			Kind:             "task",
			SourceAuditID:    "aud_1",
			CanonicalID:      "tsk_single_rb",
			StatusOrOutcome:  string(types.TaskInProgress),
			ExecutionOutcome: "ROLLED_BACK",
			RollbackCount:    1,
			LastAttemptID:    "att_1",
			RawPaths:         []string{"core/app.go"},
			RecordedAt:       now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_2",
			CanonicalID:        "tsk_repeat_rb",
			StatusOrOutcome:    string(types.TaskRegressed),
			ExecutionOutcome:   "ROLLED_BACK",
			RollbackCount:      3,
			LastAttemptID:      "att_3",
			LastFailureSummary: "Migration rollback failed due to lock timeout " + secretFail,
			RawPaths:           []string{"billing/charge.go"},
			RecordedAt:         now,
		},
	})
	if len(crossRefs) != 4 {
		t.Fatalf("expected 4 cross-session refs, got %d", len(crossRefs))
	}
	for _, r := range crossRefs {
		if strings.Contains(r.LastFailureSummary, secretFail) {
			t.Fatalf("secret leaked into CrossSessionRef.LastFailureSummary: %q", r.LastFailureSummary)
		}
		if r.CanonicalID == "F-RC1" && (r.FindingCategory != string(types.CategoryReliability) || !strings.Contains(r.RootCause, "Missing")) {
			t.Fatalf("expected RootCause and FindingCategory projected onto CrossSessionRef, got %+v", r)
		}
	}

	// Suppress a BusinessWorkflowGap AND an EvolutionRisk in RunImprovementScan to ensure NEITHER suppression is discarded!
	wfMap := AnalyzeBusinessWorkflows(sb, g, nil)
	wfOpps := workflowGapsToDiscoveryOpportunities(sb, g, wfMap, nil)
	if len(wfOpps) == 0 {
		t.Fatalf("precondition: expected billing workflow gap on billing/charge.go")
	}
	targetWF := wfOpps[0]
	targetRisk := staticRes.EvolutionRisks[0]

	scanRejMem := []types.RejectionMemoryEntry{
		{
			DecisionID:           "dec_rej_wf_and_risk",
			Outcome:              string(types.DecisionReject),
			SafePaths:            nil, // empty applies globally across workspace paths
			RejectedAlternatives: []string{RecommendationRejectionKey(targetWF), RecommendationRejectionKey(targetRisk)},
			RejectedAlternativeReasons: map[string]string{
				RecommendationRejectionKey(targetWF):   "Handled at upstream API gateway",
				RecommendationRejectionKey(targetRisk): "Deferred per milestone plan",
			},
			FreshnessVerified: true,
		},
	}

	rep, err := RunImprovementScan(sb, g, ImproveOptions{
		MaxItems:         50,
		CrossSessionRefs: crossRefs,
		RejectionMemory:  scanRejMem,
		HistoricalTradeoffs: []types.HistoricalTradeoffSummary{
			{
				DecisionID:        "dec_hist_1",
				Outcome:           string(types.DecisionAccept),
				Rationale:         "Rationale with secret " + secretAcc,
				AcceptanceReasons: map[string]string{"k1": "Accepted because " + secretAcc},
				RejectionReasons:  map[string]string{"k2": "Rejected because " + secretRej},
				SafePaths:         []string{"billing/charge.go"},
			},
		},
	})
	if err != nil {
		t.Fatalf("RunImprovementScan: %v", err)
	}

	// Check RecurringRootCauses & RepeatedRollbackTaskCount & RollbackHotspotModules.
	if rep.KnowledgeQuality.RepeatedDefectClusterCount < 1 || len(rep.KnowledgeQuality.RecurringRootCauses) < 1 {
		t.Fatalf("expected RecurringRootCauses populated across billing files, got %+v", rep.KnowledgeQuality)
	}
	if rep.KnowledgeQuality.RecurringRootCauses[0].Occurrences != 2 || rep.KnowledgeQuality.RecurringRootCauses[0].Module != "billing" {
		t.Fatalf("unexpected RecurringRootCauseSummary: %+v", rep.KnowledgeQuality.RecurringRootCauses[0])
	}
	if rep.KnowledgeQuality.RepeatedRollbackTaskCount != 1 || !slices.Equal(rep.KnowledgeQuality.RollbackHotspotModules, []string{"billing"}) {
		t.Fatalf("expected RepeatedRollbackTaskCount=1 and RollbackHotspotModules=[billing], got %+v", rep.KnowledgeQuality)
	}

	// Verify suppressed workflow gap + suppressed evolution risk are retained in SuppressedRecommendations!
	supIDs := map[string]bool{}
	for _, s := range rep.SuppressedRecommendations {
		supIDs[s.OpportunityID] = true
	}
	if !supIDs[targetWF.ID] {
		t.Fatalf("expected suppressed workflow gap %q in SuppressedRecommendations, got %+v", targetWF.ID, rep.SuppressedRecommendations)
	}
	if !supIDs[targetRisk.ID] {
		t.Fatalf("expected suppressed evolution risk %q in SuppressedRecommendations, got %+v", targetRisk.ID, rep.SuppressedRecommendations)
	}

	// Verify RankingSummary, 4-bucket sorting, repeated rollback priority > single rollback, root cause surfaced, 9 fields, SuggestedTasks.
	if rep.RankingSummary == nil ||
		rep.RankingSummary.OptionalImprovements != rep.RankingSummary.ValuableImprovements+rep.RankingSummary.ProductOpportunities {
		t.Fatalf("invalid ImprovementReport.RankingSummary: %+v", rep.RankingSummary)
	}

	var repeatTaskIdx, singleTaskIdx = -1, -1
	var sawRootCauseItem, sawLastFailure bool
	for i, it := range rep.Items {
		assertNineRecommendationFieldsPopulated(t, it.ID, it.Problem, it.EvidenceRefs, it.ImpactScope,
			it.WhyWorthHandling, it.RecommendedAction, it.Alternatives, it.ImplementationCost,
			it.EstimatedCost, it.PotentialSideEffects, it.VerificationMethod)
		if !it.Bucket.IsValid() || it.SourceKind == "" {
			t.Fatalf("item %s missing Bucket (%q) or SourceKind (%q)", it.ID, it.Bucket, it.SourceKind)
		}
		if it.PriorityScore > 100.0 || it.PriorityScore < 0.0 {
			t.Fatalf("item %s PriorityScore=%v out of normalized [0..100] bounds", it.ID, it.PriorityScore)
		}
		if it.ID == "improve:rolled_back_task:tsk_repeat_rb" {
			repeatTaskIdx = i
			if strings.Contains(it.Summary, "Migration rollback failed") && !strings.Contains(it.Summary, secretFail) {
				sawLastFailure = true
			}
		}
		if it.ID == "improve:rolled_back_task:tsk_single_rb" {
			singleTaskIdx = i
		}
		if it.Category == "repeated_defect" && strings.Contains(strings.ToLower(it.Summary), "idempotency key guard") {
			sawRootCauseItem = true
		}
		if i > 0 {
			prevRank := recommendationBucketRank(rep.Items[i-1].Bucket)
			curRank := recommendationBucketRank(it.Bucket)
			if curRank < prevRank || (curRank == prevRank && it.PriorityScore > rep.Items[i-1].PriorityScore) {
				t.Fatalf("ImprovementReport.Items not sorted by 4-bucket precedence then score desc at index %d: %+v vs %+v", i, rep.Items[i-1], it)
			}
		}
	}
	if !sawRootCauseItem {
		t.Fatalf("expected repeated_defect item surfacing normalized root cause")
	}
	if repeatTaskIdx < 0 || singleTaskIdx < 0 || repeatTaskIdx >= singleTaskIdx {
		t.Fatalf("expected repeated rollback task (%d) to rank ahead of single rollback task (%d)", repeatTaskIdx, singleTaskIdx)
	}
	if !sawLastFailure {
		t.Fatalf("expected redacted LastFailureSummary surfaced on repeated rollback task item")
	}
	if len(rep.SuggestedTasks) == 0 || !rep.SuggestedTasks[0].Bucket.IsValid() || rep.SuggestedTasks[0].VerificationMethod == "" {
		t.Fatalf("expected SuggestedImprovementTask to carry Bucket and VerificationMethod, got %+v", rep.SuggestedTasks)
	}
	if len(rep.KnowledgeQuality.HistoricalTradeoffs) != 1 ||
		strings.Contains(rep.KnowledgeQuality.HistoricalTradeoffs[0].Rationale, secretAcc) ||
		strings.Contains(rep.KnowledgeQuality.HistoricalTradeoffs[0].AcceptanceReasons["k1"], secretAcc) ||
		strings.Contains(rep.KnowledgeQuality.HistoricalTradeoffs[0].RejectionReasons["k2"], secretRej) {
		t.Fatalf("secret leaked in sanitized HistoricalTradeoffs: %+v", rep.KnowledgeQuality.HistoricalTradeoffs)
	}
}

func TestPhase8QualityHistoryTrendDegradationAndCap20(t *testing.T) {
	// 1. Direct unit checks for ComputeArchitecturalTrend states.
	if st := ComputeArchitecturalTrend(nil); st.Status != "insufficient_history" {
		t.Fatalf("expected insufficient_history for empty history, got %+v", st)
	}
	if st := ComputeArchitecturalTrend([]types.GraphQualitySnapshot{{FileCount: 3}}); st.Status != "insufficient_history" {
		t.Fatalf("expected insufficient_history for 1 snapshot, got %+v", st)
	}
	if st := ComputeArchitecturalTrend([]types.GraphQualitySnapshot{
		{OversizedFileCount: 0, HighCouplingModuleCount: 0, UntestedModuleRatio: 0.1, UnresolvedInternalImportRatio: 0.0},
		{OversizedFileCount: 2, HighCouplingModuleCount: 2, UntestedModuleRatio: 0.5, UnresolvedInternalImportRatio: 0.2},
	}); st.Status != "degrading" || st.OversizedFileDelta != 2 || st.HighCouplingModuleDelta != 2 {
		t.Fatalf("expected degrading trend, got %+v", st)
	}
	if st := ComputeArchitecturalTrend([]types.GraphQualitySnapshot{
		{OversizedFileCount: 2, HighCouplingModuleCount: 2, UntestedModuleRatio: 0.6, UnresolvedInternalImportRatio: 0.3},
		{OversizedFileCount: 0, HighCouplingModuleCount: 0, UntestedModuleRatio: 0.0, UnresolvedInternalImportRatio: 0.0},
	}); st.Status != "improving" {
		t.Fatalf("expected improving trend, got %+v", st)
	}
	if st := ComputeArchitecturalTrend([]types.GraphQualitySnapshot{
		{OversizedFileCount: 1, HighCouplingModuleCount: 1, UntestedModuleRatio: 0.25, UnresolvedInternalImportRatio: 0.0},
		{OversizedFileCount: 1, HighCouplingModuleCount: 1, UntestedModuleRatio: 0.25, UnresolvedInternalImportRatio: 0.0},
	}); st.Status != "stable" {
		t.Fatalf("expected stable trend, got %+v", st)
	}

	// 2. Live SyncGraph quality history progression -> degrading trend emits architectural_degradation ImprovementItem.
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":          "module example.com/trend8\n\ngo 1.24\n",
		"pkg/a/a.go":      "package a\nfunc A() int { return 1 }\n",
		"pkg/a/a_test.go": "package a\nimport \"testing\"\nfunc TestA(t *testing.T) { if A() != 1 { t.Fatal() } }\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph 1: %v", err)
	}
	if len(g1.QualityHistory) != 1 {
		t.Fatalf("expected 1 snapshot after first sync, got %d", len(g1.QualityHistory))
	}

	// Calling CarryOverAndReconcileHistoricalNodes again with identical metrics and same timestamp avoids duplicates.
	g1Dup := types.CloneProjectKnowledgeGraph(*g1)
	CarryOverAndReconcileHistoricalNodes(&g1Dup, g1, sb)
	if len(g1Dup.QualityHistory) != 1 {
		t.Fatalf("expected duplicate identical snapshot not to append, got len=%d", len(g1Dup.QualityHistory))
	}

	// Add untested modules & an oversized file to trigger degrading trend on second sync.
	var bigCode strings.Builder
	bigCode.WriteString("package big\nfunc Run() int {\n")
	for i := 0; i < 650; i++ {
		bigCode.WriteString("\t_ = 1 // padding line to exceed oversized byte and line counts cleanly\n")
	}
	bigCode.WriteString("\treturn 1\n}\n")
	writeTestFiles(t, ws, map[string]string{
		"pkg/big/big.go": bigCode.String(),
		"pkg/u1/u1.go":   "package u1\nfunc U1() int { return 1 }\n",
	})
	g2, err := SyncGraph(context.Background(), sb, g1, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph 2: %v", err)
	}
	if len(g2.QualityHistory) != 2 {
		t.Fatalf("expected 2 quality history snapshots, got %d", len(g2.QualityHistory))
	}
	rep, err := RunImprovementScan(sb, g2, ImproveOptions{MaxItems: 30})
	if err != nil {
		t.Fatalf("RunImprovementScan after degradation: %v", err)
	}
	if rep.KnowledgeQuality.ArchitecturalTrend == nil || rep.KnowledgeQuality.ArchitecturalTrend.Status != "degrading" {
		t.Fatalf("expected degrading ArchitecturalTrend in KnowledgeQualityReport, got %+v", rep.KnowledgeQuality.ArchitecturalTrend)
	}
	sawTrendItem := false
	for _, it := range rep.Items {
		if it.ID == "improve:architectural_degradation:trend" && it.Category == "architectural_degradation" {
			sawTrendItem = true
		}
	}
	if !sawTrendItem {
		t.Fatalf("expected improve:architectural_degradation:trend item in ImprovementReport.Items, got %+v", rep.Items)
	}

	// 3. History cap enforcement at 20 snapshots across >20 sync/carryover iterations.
	gCap := types.CloneProjectKnowledgeGraph(*g2)
	gCap.QualityHistory = nil
	baseTS := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 25; i++ {
		next := types.CloneProjectKnowledgeGraph(*g2)
		next.SyncedAt = baseTS.Add(time.Duration(i+1) * time.Minute)
		CarryOverAndReconcileHistoricalNodes(&next, &gCap, sb)
		gCap = next
	}
	if len(gCap.QualityHistory) != 20 {
		t.Fatalf("expected QualityHistory capped at 20 snapshots, got %d", len(gCap.QualityHistory))
	}
	wantFirstTS := baseTS.Add(6 * time.Minute)
	if !gCap.QualityHistory[0].SyncedAt.Equal(wantFirstTS) {
		t.Fatalf("expected oldest surviving snapshot at %v (most recent 20), got %v", wantFirstTS, gCap.QualityHistory[0].SyncedAt)
	}
}

func TestPhase8RequirementBaselineOpenAPISwaggerProtoAndDecisionSourceFilesProvenance(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":                       "module example.com/spec8\n\ngo 1.24\n",
		"pkg/svc/svc.go":               "package svc\nfunc Process() int { return 1 }\n",
		"pkg/svc/extra.go":             "package svc\nfunc Extra() int { return 2 }\n",
		"openapi.yaml":                 "openapi: 3.1.0\ninfo:\n  title: Test\n",
		"services/orders/swagger.json": `{"swagger":"2.0"}`,
		"api/orders.proto":             "syntax = \"proto3\"; message Order { string id = 1; }\n",
		"proto/shared.proto":           "syntax = \"proto3\"; message Shared { string id = 1; }\n",
		"docs/specs/events.proto":      "syntax = \"proto3\"; message Event { string id = 1; }\n",
		"vendor/ignored.proto":         "syntax = \"proto3\"; message Ignored {}\n",
		"secret_openapi.yaml":          "should stay excluded if sensitive",
		".env":                         "SECRET=1",
	})
	// Create oversized spec (>1 MiB) that should be safely skipped by CollectRequirementBaseline.
	bigSpec := strings.Repeat("# padding spec\n", 80000) // ~1.2 MB
	writeTestFiles(t, ws, map[string]string{
		"docs/specs/openapi.json": bigSpec,
	})

	sb := newTestSandbox(t, ws, []string{"*secret*"})
	reqBase, err := CollectRequirementBaseline(sb, 200)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline: %v", err)
	}
	got := map[string]bool{}
	for _, entry := range reqBase {
		got[entry.Path] = true
	}
	for _, want := range []string{
		"openapi.yaml",
		"services/orders/swagger.json",
		"api/orders.proto",
		"proto/shared.proto",
		"docs/specs/events.proto",
	} {
		if !got[want] {
			t.Fatalf("expected requirement baseline to include %q, got %+v", want, got)
		}
	}
	for _, forbid := range []string{"vendor/ignored.proto", "docs/specs/openapi.json", "secret_openapi.yaml", ".env"} {
		if got[forbid] {
			t.Fatalf("expected requirement baseline NOT to include %q, got %+v", forbid, got)
		}
	}

	// OpenAPI spec mutation triggers RequirementsChanged=true in EvaluateDecisionFreshnessWithOptions.
	liveFP, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	codeSHA, _, _ := ComputeCodeInventorySHA256(sb, 200)
	recReq := types.DecisionRecord{
		ID:                          "dec_openapi",
		Outcome:                     types.DecisionAccept,
		SnapshotSHA:                 liveFP,
		SnapshotFormat:              "workspace_fingerprint_v2",
		RequirementBaseline:         reqBase,
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         codeSHA,
	}
	writeTestFiles(t, ws, map[string]string{
		"openapi.yaml": "openapi: 3.1.0\ninfo:\n  title: Changed API Title\n",
	})
	reqBase2, err := CollectRequirementBaseline(sb, 200)
	if err != nil {
		t.Fatalf("CollectRequirementBaseline after edit: %v", err)
	}
	liveFP2, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	st := EvaluateDecisionFreshnessWithOptions(sb, recReq, []types.DecisionRecord{recReq}, liveFP2, reqBase2, true, codeSHA)
	if !st.RequirementsChanged || !st.Stale || !slices.Contains(st.ChangedRequirementPaths, "openapi.yaml") {
		t.Fatalf("expected openapi.yaml edit to report RequirementsChanged=true, got %+v", st)
	}

	// Decision-time source_files_digest provenance in UpsertDecisionInGraph + ReconcileHistoricalNodesAgainstLiveGraph.
	g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	// (a) Historical decision WITHOUT ContractBaseline -> provenance="unknown" and NO live-disk digest substitution.
	histDec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_hist_no_base",
		AuditID:   "aud_p8",
		Outcome:   types.DecisionAccept,
		Rationale: "Historical decision",
		CreatedAt: now,
	})
	if !UpsertDecisionInGraph(g, sb, histDec, []string{"pkg/svc/svc.go"}, now) {
		t.Fatalf("UpsertDecisionInGraph(histDec) failed")
	}
	histNode := g.Nodes["decision:aud_p8:dec_hist_no_base"]
	if histNode.Metadata["source_files_provenance"] != "unknown" || histNode.Metadata["source_files_digest"] != "" {
		t.Fatalf("expected unknown provenance with zero live-disk digest substitution, got %+v", histNode.Metadata)
	}

	// Backfill histDec with verified ContractBaseline later -> upgrades cleanly to decision_contract_baseline.
	svcBytes := []byte("package svc\nfunc Process() int { return 1 }\n")
	svcSig := ComputeFileContractSignatureFromBytes("pkg/svc/svc.go", svcBytes)
	histDecWithBase := histDec
	histDecWithBase.ContractBaseline = []types.DecisionContractSignature{svcSig}
	dig2, err := types.ComputeDecisionRecordDigest(histDecWithBase)
	if err != nil {
		t.Fatalf("ComputeDecisionRecordDigest backfill: %v", err)
	}
	histDecWithBase.RecordDigest = dig2
	if !UpsertDecisionInGraph(g, sb, histDecWithBase, []string{"pkg/svc/svc.go"}, now.Add(time.Minute)) {
		t.Fatalf("UpsertDecisionInGraph backfill failed")
	}
	backfilled := g.Nodes["decision:aud_p8:dec_hist_no_base"]
	expectedSum := sha256.Sum256([]byte("pkg/svc/svc.go\x00" + svcSig.FileSHA256))
	wantDigest := hex.EncodeToString(expectedSum[:])
	if backfilled.Metadata["source_files_provenance"] != "decision_contract_baseline" ||
		backfilled.Metadata["source_files_digest"] != wantDigest ||
		!strings.Contains(backfilled.Metadata["source_files_digest_paths"], "pkg/svc/svc.go") {
		t.Fatalf("backfill provenance mismatch: want digest=%s, got meta=%+v", wantDigest, backfilled.Metadata)
	}

	// (b) Decision WITH decision-time ContractBaseline captured BEFORE live code changed ->
	//     re-upserting after live file drift NEVER overwrites the decision-time digest, AND
	//     reconciliation compares strictly against source_files_digest_paths!
	decWithBase := buildCanonicalDecision(t, types.DecisionRecord{
		ID:               "dec_baseline_1",
		AuditID:          "aud_p8",
		Outcome:          types.DecisionReject,
		Rationale:        "Keep original impl",
		ContractBaseline: []types.DecisionContractSignature{svcSig},
		CreatedAt:        now,
	})
	if !UpsertDecisionInGraph(g, sb, decWithBase, []string{"pkg/svc/svc.go", "pkg/svc/extra.go"}, now) {
		t.Fatalf("UpsertDecisionInGraph(decWithBase) failed")
	}
	nodeBase := g.Nodes["decision:aud_p8:dec_baseline_1"]
	if nodeBase.Metadata["source_files_provenance"] != "decision_contract_baseline" ||
		nodeBase.Metadata["source_files_digest"] != wantDigest {
		t.Fatalf("unexpected initial baseline provenance: %+v", nodeBase.Metadata)
	}
	var recordedPaths []string
	if jerr := json.Unmarshal([]byte(nodeBase.Metadata["source_files_digest_paths"]), &recordedPaths); jerr != nil ||
		!slices.Equal(recordedPaths, []string{"pkg/svc/svc.go"}) {
		t.Fatalf("expected source_files_digest_paths=[pkg/svc/svc.go] (NOT extra.go), got %q", nodeBase.Metadata["source_files_digest_paths"])
	}

	// Modify pkg/svc/svc.go on disk, re-sync -> ReconcileHistoricalNodesAgainstLiveGraph marks decision stale & preserves decision-time digest!
	writeTestFiles(t, ws, map[string]string{
		"pkg/svc/svc.go": "package svc\nfunc Process() int { return 999 }\n",
	})
	gDrift, err := SyncGraph(context.Background(), sb, g, DefaultSyncOptions())
	if err != nil {
		t.Fatalf("SyncGraph after drift: %v", err)
	}
	// Even if UpsertDecisionInGraph is called again after drift with unbaselined copy or original rec, recorded digest must NOT be overwritten!
	if !UpsertDecisionInGraph(gDrift, sb, decWithBase, []string{"pkg/svc/svc.go", "pkg/svc/extra.go"}, now.Add(2*time.Minute)) {
		t.Fatalf("re-upsert after drift failed")
	}
	driftedNode := gDrift.Nodes["decision:aud_p8:dec_baseline_1"]
	if driftedNode.Metadata["source_files_digest"] != wantDigest {
		t.Fatalf("decision-time source_files_digest was overwritten after live drift: got %q want %q",
			driftedNode.Metadata["source_files_digest"], wantDigest)
	}
	if !driftedNode.Stale || driftedNode.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected drifted decision node marked Stale=true & superseded_by_live_code=true, got %+v", driftedNode)
	}

	// Verify direct ReconcileHistoricalNodesAgainstLiveGraph compares ONLY source_files_digest_paths against graph.Files.
	directG := types.CloneProjectKnowledgeGraph(*gDrift)
	dn := directG.Nodes["decision:aud_p8:dec_baseline_1"]
	dn.Stale = false
	delete(dn.Metadata, "superseded_by_live_code")
	directG.Nodes["decision:aud_p8:dec_baseline_1"] = dn
	ReconcileHistoricalNodesAgainstLiveGraph(&directG, sb)
	reconciled := directG.Nodes["decision:aud_p8:dec_baseline_1"]
	if !reconciled.Stale || reconciled.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected ReconcileHistoricalNodesAgainstLiveGraph to detect drift against source_files_digest_paths, got %+v", reconciled)
	}

	// Also verify histDec missing provenance stays explicit "unknown" across SyncGraph.
	histNoBase := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_stay_unknown",
		AuditID:   "aud_p8",
		Outcome:   types.DecisionAccept,
		Rationale: fmt.Sprintf("Old pre-Phase-8 record %d", 1),
		CreatedAt: now,
	})
	UpsertDecisionInGraph(g, sb, histNoBase, []string{"pkg/svc/extra.go"}, now)
	ReconcileHistoricalNodesAgainstLiveGraph(g, sb)
	if g.Nodes["decision:aud_p8:dec_stay_unknown"].Metadata["source_files_provenance"] != "unknown" {
		t.Fatalf("expected unknown provenance preserved across reconcile, got %+v", g.Nodes["decision:aud_p8:dec_stay_unknown"].Metadata)
	}
}

func TestPhase8Batch1DiscoveryPlaceholderAndServiceLocalProtoBaseline(t *testing.T) {
	// F-005: Reject explicit placeholder/filler text in RecommendedSolution and EstimatedCost
	// across ValidateDiscoveryOpportunity, ParseDiscoveryModelResponse, and MergeModelDiscovery.
	t.Run("f005_reject_placeholder_recommended_solution_and_estimated_cost", func(t *testing.T) {
		ws := t.TempDir()
		writeTestFiles(t, ws, map[string]string{
			"go.mod":         "module example.com/p8f005\n\ngo 1.24\n",
			"pkg/api/api.go": "package api\nfunc Handle() error { return nil }\n",
		})
		sb := newTestSandbox(t, ws, nil)
		g, err := SyncGraph(context.Background(), sb, nil, DefaultSyncOptions())
		if err != nil {
			t.Fatalf("SyncGraph: %v", err)
		}

		valid := makeValidTestOpportunity("pkg/api/api.go")
		valid.SourceKind = "model_inference"
		valid.Bucket = types.BucketValuableImprovement
		valid.Problem = "Handle lacks request timeout enforcement."
		valid.ImpactScope = "pkg/api"
		valid.WhyWorthHandling = "Prevents worker starvation when upstream stalls."
		valid.RecommendedSolution = "Propagate context timeout through Handle."
		valid.EstimatedCost = "Low - 0.5 day"
		valid.Alternatives = []string{"Wrap route with http.TimeoutHandler", "Pass ctx deadline explicitly"}
		valid.PotentialSideEffects = []string{"Slow callers receive deadline exceeded errors"}
		valid.VerificationMethod = "Run go test -race ./pkg/api with timeout fixture"

		if _, err := ValidateDiscoveryOpportunity(sb, g, valid); err != nil {
			t.Fatalf("expected valid opportunity (including dashed cost range) to pass: %v", err)
		}

		badSol := types.CloneDiscoveryOpportunity(valid)
		badSol.RecommendedSolution = "TBD"
		if _, err := ValidateDiscoveryOpportunity(sb, g, badSol); err == nil {
			t.Fatalf("F-005 violation: ValidateDiscoveryOpportunity must reject RecommendedSolution=TBD")
		}

		badCost := types.CloneDiscoveryOpportunity(valid)
		badCost.EstimatedCost = "TODO"
		if _, err := ValidateDiscoveryOpportunity(sb, g, badCost); err == nil {
			t.Fatalf("F-005 violation: ValidateDiscoveryOpportunity must reject EstimatedCost=TODO")
		}

		for _, fillerSol := range []string{"fix it", "Fix it.", "improve it", "do it"} {
			badFiller := types.CloneDiscoveryOpportunity(valid)
			badFiller.RecommendedSolution = fillerSol
			if _, err := ValidateDiscoveryOpportunity(sb, g, badFiller); err == nil {
				t.Fatalf("F-005 violation: ValidateDiscoveryOpportunity must reject filler RecommendedSolution=%q", fillerSol)
			}
		}

		// Negative model-merge test with both Phase 8 and legacy candidates containing TBD/TODO placeholders.
		mergeJSON := `{
  "opportunities": [
    {
      "id": "m-valid-keep",
      "title": "Enforce deadline in pkg/api/api.go",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "problem": "Missing context deadline",
      "what_is_missing": "Context timeout in Handle",
      "why_it_matters": "Prevents hung goroutines",
      "impact_scope": "pkg/api",
      "affected_workflow": "API handling",
      "why_worth_handling": "Bounds tail latency",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Hung workers",
      "recommended_solution": "Pass ctx with timeout into Handle",
      "alternatives": ["Use http.TimeoutHandler", "Check ctx.Done inside Handle"],
      "estimated_cost": "Low (<0.5 day)",
      "expected_benefit": "Bounded handler duration",
      "potential_side_effects": ["Canceled callers receive deadline exceeded errors"],
      "verification_method": "Run go test -race ./pkg/api with deadline fixture",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.85
    },
    {
      "id": "m-bad-solution-tbd",
      "title": "Placeholder solution candidate",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "problem": "Missing retry backoff",
      "what_is_missing": "Backoff policy",
      "why_it_matters": "Reduces thundering herd",
      "impact_scope": "pkg/api",
      "affected_workflow": "API retries",
      "why_worth_handling": "Improves recovery stability",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Retry storms",
      "recommended_solution": "TBD",
      "alternatives": ["Add exponential backoff", "Cap retry count"],
      "estimated_cost": "Low (0.5 day)",
      "expected_benefit": "Smoother recovery",
      "potential_side_effects": ["Slightly longer retry latency"],
      "verification_method": "Run go test -race ./pkg/api with retry fixture",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 1,
      "confidence": 0.8
    },
    {
      "id": "m-bad-cost-todo",
      "title": "Placeholder estimated cost candidate",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "problem": "Missing circuit breaker",
      "what_is_missing": "Circuit breaker",
      "why_it_matters": "Isolates failing dependencies",
      "impact_scope": "pkg/api",
      "affected_workflow": "API upstream calls",
      "why_worth_handling": "Prevents cascading failures",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Cascading outages",
      "recommended_solution": "Wrap upstream call with bounded circuit breaker",
      "alternatives": ["Fail fast on consecutive errors", "Shed load at ingress"],
      "estimated_cost": "TODO",
      "expected_benefit": "Faster failure isolation",
      "potential_side_effects": ["Short-circuiting may reject transient bursts"],
      "verification_method": "Run go test -race ./pkg/api with fault injection",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.8
    },
    {
      "id": "m-bad-solution-fix-it",
      "title": "Filler phrase fix it solution",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "problem": "Missing error wrap",
      "what_is_missing": "Wrapped error context",
      "why_it_matters": "Aids incident triage",
      "impact_scope": "pkg/api",
      "affected_workflow": "API errors",
      "why_worth_handling": "Speeds root cause analysis",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Opaque error logs",
      "recommended_solution": "fix it",
      "alternatives": ["Wrap with fmt.Errorf %w", "Attach structured error code"],
      "estimated_cost": "Low (0.5 day)",
      "expected_benefit": "Actionable diagnostics",
      "potential_side_effects": ["Error strings include caller context"],
      "verification_method": "Run go test -race ./pkg/api asserting errors.Is",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    },
    {
      "id": "m-legacy-bad-solution-tbd",
      "title": "Legacy placeholder solution",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Missing validation",
      "why_it_matters": "Prevents bad payloads",
      "affected_workflow": "API ingress",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Invalid inputs processed",
      "recommended_solution": "TBD",
      "estimated_cost": "Low (0.5 day)",
      "expected_benefit": "Input safety",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    },
    {
      "id": "m-legacy-bad-solution-fix-it",
      "title": "Legacy filler fix it solution",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Missing guard",
      "why_it_matters": "Prevents panic",
      "affected_workflow": "API ingress",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Nil dereference",
      "recommended_solution": "fix it",
      "estimated_cost": "Low (0.5 day)",
      "expected_benefit": "Crash resistance",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.8
    },
    {
      "id": "m-bad-expected-benefit-tbd",
      "title": "Placeholder expected benefit only",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "bucket": "valuable_improvement",
      "what_is_missing": "Missing request timeout on API handler",
      "problem": "Handle lacks context timeout propagation",
      "why_it_matters": "Prevents unbounded request hang",
      "impact_scope": "pkg/api",
      "affected_workflow": "API handling",
      "why_worth_handling": "Protects worker pool from slow downstreams",
      "evidence_refs": ["pkg/api/api.go:2"],
      "consequence_if_unresolved": "Goroutines stall indefinitely",
      "recommended_solution": "Pass ctx with timeout into Handle",
      "alternatives": ["Use http.TimeoutHandler", "Set client timeout"],
      "estimated_cost": "Low (0.5 day)",
      "expected_benefit": "TBD",
      "potential_side_effects": ["Long uploads need higher timeout"],
      "verification_method": "Run go test -race ./pkg/api asserting DeadlineExceeded",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.85
    }
  ]
}`
		merged, err := MergeModelDiscovery(DiscoverResult{}, mergeJSON, sb, g, DiscoverOptions{})
		if err != nil {
			t.Fatalf("MergeModelDiscovery: %v", err)
		}
		if merged.RejectedCount != 6 || len(merged.Opportunities) != 1 || merged.Opportunities[0].ID != "m-valid-keep" {
			t.Fatalf("F-005/F-009 violation: expected 6 placeholder/filler candidates rejected (including expected_benefit=TBD) and only m-valid-keep kept, got rejected=%d opps=%+v",
				merged.RejectedCount, merged.Opportunities)
		}
	})

	// F-006: Service-local .proto files anywhere in the bounded, deny-filtered workspace walk
	// MUST be captured by CollectRequirementBaseline and trigger drift detection on edit.
	t.Run("f006_service_local_proto_baseline_capture_and_drift", func(t *testing.T) {
		ws := t.TempDir()
		writeTestFiles(t, ws, map[string]string{
			"go.mod":                          "module example.com/p8f006\n\ngo 1.24\n",
			"services/billing/billing.go":     "package billing\nfunc Charge() error { return nil }\n",
			"services/billing/contract.proto": "syntax = \"proto3\";\npackage billing;\nmessage ChargeRequest { string id = 1; }\n",
			"vendor/thirdparty.proto":         "syntax = \"proto3\";\nmessage Ignored {}\n",
			"services/billing/secret.proto":   "syntax = \"proto3\";\nmessage Secret {}\n",
		})
		sb := newTestSandbox(t, ws, []string{"*secret*"})

		reqBase1, err := CollectRequirementBaseline(sb, 200)
		if err != nil {
			t.Fatalf("CollectRequirementBaseline: %v", err)
		}
		got := map[string]bool{}
		for _, entry := range reqBase1 {
			got[entry.Path] = true
		}
		if !got["services/billing/contract.proto"] {
			t.Fatalf("F-006 violation: expected service-local services/billing/contract.proto captured, got %+v", got)
		}
		if got["vendor/thirdparty.proto"] || got["services/billing/secret.proto"] {
			t.Fatalf("expected vendor and denied secret .proto files excluded, got %+v", got)
		}

		liveFP1, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		codeSHA1, _, _ := ComputeCodeInventorySHA256(sb, 200)
		rec := types.DecisionRecord{
			ID:                          "dec_proto_local",
			Outcome:                     types.DecisionAccept,
			SnapshotSHA:                 liveFP1,
			SnapshotFormat:              "workspace_fingerprint_v2",
			RequirementBaseline:         reqBase1,
			RequirementBaselineCaptured: true,
			CodeInventorySHA256:         codeSHA1,
		}

		// Edit service-local .proto and verify requirement drift detection fires.
		writeTestFiles(t, ws, map[string]string{
			"services/billing/contract.proto": "syntax = \"proto3\";\npackage billing;\nmessage ChargeRequest { string id = 1; int64 amount_cents = 2; }\n",
		})
		reqBase2, err := CollectRequirementBaseline(sb, 200)
		if err != nil {
			t.Fatalf("CollectRequirementBaseline after proto edit: %v", err)
		}
		liveFP2, _ := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		st := EvaluateDecisionFreshnessWithOptions(sb, rec, []types.DecisionRecord{rec}, liveFP2, reqBase2, true, codeSHA1)
		if !st.RequirementsChanged || !st.Stale || st.RequirementComparison != "changed" ||
			!slices.Contains(st.ChangedRequirementPaths, "services/billing/contract.proto") {
			t.Fatalf("F-006 violation: expected service-local .proto edit to trigger RequirementsChanged=true, got %+v", st)
		}
	})
}
