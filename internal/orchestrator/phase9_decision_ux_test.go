package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase9DecisionJudgmentFrameworkValidationAndFingerprint(t *testing.T) {
	ws := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("go.mod", "module example.com/phase9dec\n\ngo 1.24\n")
	mustWrite("orders/service.go", "package orders\n\nfunc Submit(id string) error {\n\treturn nil\n}\n")

	cfg := config.DefaultConfig()
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	auditID := "aud_phase9_dec_judgment"
	seedPhase7AuditSession(t, svc, ws, auditID, "orders/service.go:3")

	// 1. Bounds validation on both Discuss and Decide for all 5 new optional 1..5 scores.
	invalidDims := []struct {
		name string
		dims types.AlternativeDimensionScores
	}{
		{"long_term_complexity_high", types.AlternativeDimensionScores{LongTermComplexity: 6}},
		{"long_term_complexity_neg", types.AlternativeDimensionScores{LongTermComplexity: -1}},
		{"user_impact_high", types.AlternativeDimensionScores{UserImpact: 6}},
		{"migration_requirements_neg", types.AlternativeDimensionScores{MigrationRequirements: -2}},
		{"reversibility_high", types.AlternativeDimensionScores{Reversibility: 7}},
		{"evidence_quality_high", types.AlternativeDimensionScores{EvidenceQuality: 6}},
	}
	for _, tc := range invalidDims {
		t.Run("validate_"+tc.name, func(t *testing.T) {
			if _, derr := svc.Discuss(context.Background(), transport.DiscussRequest{
				Action:  "start",
				AuditID: auditID,
				Topic:   "Invalid score test",
				Proposal: &transport.DiscussProposalInput{
					Title:      "Bad eval",
					Summary:    "Invalid dimension bounds",
					Evaluation: &types.AlternativeEvaluation{Dimensions: tc.dims},
				},
			}, nil); derr == nil {
				t.Fatalf("expected Discuss validation error for %s", tc.name)
			}
			if _, derr := svc.Decide(context.Background(), transport.DecideRequest{
				Action:     "record",
				AuditID:    auditID,
				Outcome:    types.DecisionAccept,
				Rationale:  "Testing validation",
				Evaluation: &types.AlternativeEvaluation{Dimensions: tc.dims},
			}); derr == nil {
				t.Fatalf("expected Decide validation error for %s", tc.name)
			}
		})
	}

	// 2. Start discussion with Proposal A (uses explicit UserImpact + MigrationPlan + ReversibilityNotes + EvidenceUncertaintySummary)
	//    and Counter with Proposal B (omits UserImpact to test legacy UserExperience fallback + lists MORE existing alternatives
	//    so we prove existing_alternatives is strictly UNSCORED and never declares a winner by count!).
	startResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Order submission guard design",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option A: Inline guard helper",
			Summary:       "Add inline validation helper with zero schema migration",
			Approach:      "Inline guard function in orders/service.go",
			AffectedFiles: []string{"orders/service.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:       5,
					UserExperience:               3,
					UserImpact:                   5, // explicit Phase 9 override over UserExperience=3
					Complexity:                   2,
					Simplicity:                   5,
					LongTermComplexity:           5,
					Maintainability:              5,
					Performance:                  5,
					Reliability:                  5,
					Compatibility:                5,
					Extensibility:                4,
					ImplementationCost:           1,
					LongTermOperationalCost:      1,
					OperationalCost:              5,
					MigrationRequirements:        5,
					Reversibility:                5,
					EvidenceQuality:              4,
				},
				ExistingAlternativesConsidered: []string{"Reuse existing request validator"},
				MigrationPlan:                  "Zero migration needed; pure in-process guard.",
				ReversibilityNotes:             "Single commit revert with no persistent state change.",
				EvidenceUncertaintySummary:     "Verified live call sites; minor latency impact under load unmeasured.",
				SupportingEvidence:             []string{"orders/service.go:3"},
				Confidence:                     0.9,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	if len(startResp.Proposals) == 0 {
		t.Fatalf("expected proposal from Discuss start, got %+v", startResp)
	}
	propA := startResp.Proposals[len(startResp.Proposals)-1].ID
	threadID := startResp.Thread.ID

	counterResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: threadID,
		Stance:   "COUNTER",
		Message:  "Compare with external rules service",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option B: External validation service",
			Summary:       "Extract rules engine into separate microservice",
			Approach:      "Deploy standalone gRPC validator",
			AffectedFiles: []string{"orders/service.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  5,
					UserExperience:          4, // UserImpact omitted (0) -> must fall back to UserExperience=4!
					Complexity:              4,
					Simplicity:              2,
					LongTermComplexity:      2,
					Maintainability:         3,
					Performance:             3,
					Reliability:             3,
					Compatibility:           3,
					Extensibility:           5,
					ImplementationCost:      5,
					LongTermOperationalCost: 4,
					OperationalCost:         2,
					MigrationRequirements:   2,
					Reversibility:           2,
					EvidenceQuality:         2,
				},
				ExistingAlternativesConsidered: []string{"Existing validator", "Shared Go package", "Middleware filter"},
				MigrationPlan:                  "Requires dual-write cutover and gRPC rollout.",
				ReversibilityNotes:             "Rollback requires client flag and service drain.",
				EvidenceUncertaintySummary:     "High operational uncertainty on tail latency.",
				SupportingEvidence:             []string{"orders/service.go:3"},
				Confidence:                     0.55,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss counter: %v", err)
	}
	if len(counterResp.Proposals) < 2 {
		t.Fatalf("expected counter proposal from Discuss respond, got %+v", counterResp)
	}
	propB := counterResp.Proposals[len(counterResp.Proposals)-1].ID

	// 3. Record decision with BOTH AcceptedRecommendationReasons and RejectedAlternativeReasons.
	decResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		ThreadID:                threadID,
		FindingIDs:              []string{"F-1"},
		ProposalIDs:             []string{propA},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Option A keeps long-term complexity low with zero migration risk.",
		AcceptedRecommendations: []string{"inline-guard-helper"},
		AcceptedRecommendationReasons: map[string]string{
			"inline-guard-helper": "Simple, immediately reversible, zero external infrastructure overhead.",
		},
		RejectedAlternatives: []string{"External validation service"},
		RejectedAlternativeReasons: map[string]string{
			"External validation service": "Disproportionate operational cost and complex migration.",
		},
	})
	if err != nil {
		t.Fatalf("Decide record: %v", err)
	}
	if decResp.Decision == nil || decResp.DecisionBrief == nil {
		t.Fatalf("expected Decision and DecisionBrief, got %+v", decResp)
	}
	if got := decResp.Decision.AcceptedRecommendationReasons["inline-guard-helper"]; !strings.Contains(got, "reversible") {
		t.Fatalf("expected persisted AcceptedRecommendationReasons on DecisionRecord, got %+v", decResp.Decision.AcceptedRecommendationReasons)
	}
	if got := decResp.DecisionBrief.AcceptedRecommendationReasons["inline-guard-helper"]; !strings.Contains(got, "reversible") {
		t.Fatalf("expected AcceptedRecommendationReasons on DecisionBrief, got %+v", decResp.DecisionBrief.AcceptedRecommendationReasons)
	}
	if got := decResp.DecisionBrief.RejectedAlternativeReasons["External validation service"]; !strings.Contains(got, "operational cost") {
		t.Fatalf("expected RejectedAlternativeReasons on DecisionBrief, got %+v", decResp.DecisionBrief.RejectedAlternativeReasons)
	}

	// 4. Verify legacy TradeoffComparison keeps EXACT 9 canonical rows and exact order.
	wantLegacyDims := []string{
		"correctness",
		"functional_completeness",
		"simplicity",
		"maintainability",
		"extensibility",
		"performance",
		"compatibility",
		"operational_cost",
		"implementation_effort",
	}
	if len(decResp.DecisionBrief.TradeoffComparison) != len(wantLegacyDims) {
		t.Fatalf("legacy TradeoffComparison len=%d, want %d", len(decResp.DecisionBrief.TradeoffComparison), len(wantLegacyDims))
	}
	for i, want := range wantLegacyDims {
		if got := decResp.DecisionBrief.TradeoffComparison[i].Dimension; got != want {
			t.Fatalf("legacy TradeoffComparison[%d]=%q, want %q", i, got, want)
		}
	}

	// 5. Verify additive JudgmentComparison emits EXACT 9 Phase 9 rows and exact semantics.
	wantJudgmentDims := []string{
		"existing_alternatives",
		"simplicity",
		"long_term_complexity",
		"operational_cost",
		"user_impact",
		"compatibility",
		"migration_requirements",
		"reversibility",
		"evidence_and_uncertainty",
	}
	jRows := decResp.DecisionBrief.JudgmentComparison
	if len(jRows) != len(wantJudgmentDims) {
		t.Fatalf("JudgmentComparison len=%d, want %d: %+v", len(jRows), len(wantJudgmentDims), jRows)
	}
	byDim := map[string]types.DimensionComparisonRow{}
	for i, want := range wantJudgmentDims {
		if jRows[i].Dimension != want {
			t.Fatalf("JudgmentComparison[%d]=%q, want %q", i, jRows[i].Dimension, want)
		}
		byDim[want] = jRows[i]
	}
	// existing_alternatives MUST be strictly UNSCORED (never picks winner by count).
	eaRow := byDim["existing_alternatives"]
	if eaRow.LeadingProposalID != "" || len(eaRow.ScoresByProposal) != 0 {
		t.Fatalf("existing_alternatives must be unscored with empty winner and nil scores, got %+v", eaRow)
	}
	if !strings.Contains(eaRow.TradeoffNote, "Reuse existing request validator") || !strings.Contains(eaRow.TradeoffNote, "Shared Go package") {
		t.Fatalf("existing_alternatives TradeoffNote should list considered alternatives per option, got %q", eaRow.TradeoffNote)
	}
	// user_impact: Option A uses explicit UserImpact=5, Option B falls back to legacy UserExperience=4.
	uiRow := byDim["user_impact"]
	if uiRow.ScoresByProposal[propA] != 5 || uiRow.ScoresByProposal[propB] != 4 || uiRow.LeadingProposalID != propA {
		t.Fatalf("user_impact expected %s=5, %s=4 (fallback from UserExperience), leader=%s; got %+v", propA, propB, propA, uiRow)
	}
	// Context inclusion in TradeoffNote & favorability winners (5 = most favorable).
	if !strings.Contains(byDim["migration_requirements"].TradeoffNote, "Zero migration needed") || byDim["migration_requirements"].LeadingProposalID != propA {
		t.Fatalf("migration_requirements missing MigrationPlan context or wrong winner: %+v", byDim["migration_requirements"])
	}
	if !strings.Contains(byDim["reversibility"].TradeoffNote, "Single commit revert") || byDim["reversibility"].LeadingProposalID != propA {
		t.Fatalf("reversibility missing ReversibilityNotes context or wrong winner: %+v", byDim["reversibility"])
	}
	if !strings.Contains(byDim["evidence_and_uncertainty"].TradeoffNote, "Verified live call sites") || byDim["evidence_and_uncertainty"].LeadingProposalID != propA {
		t.Fatalf("evidence_and_uncertainty missing EvidenceUncertaintySummary context or wrong winner: %+v", byDim["evidence_and_uncertainty"])
	}

	// 6. Fingerprint backward compatibility & Phase 9 sensitivity.
	histReq := transport.DecideRequest{
		Action:    "record",
		AuditID:   auditID,
		Outcome:   types.DecisionAccept,
		Rationale: "Historical decision",
		Evaluation: &types.AlternativeEvaluation{
			Dimensions: types.AlternativeDimensionScores{
				Simplicity:    4,
				Compatibility: 5,
			},
			Confidence: 0.8,
		},
	}
	histCopy := histReq
	histCopy.Evaluation = &types.AlternativeEvaluation{
		Dimensions: types.AlternativeDimensionScores{
			Simplicity:    4,
			Compatibility: 5,
		},
		Confidence: 0.8,
	}
	fpHist1 := computeDecideRequestFingerprint(histReq)
	fpHist2 := computeDecideRequestFingerprint(histCopy)
	if fpHist1 != fpHist2 {
		t.Fatalf("identical historical DecideRequests must produce identical fingerprints: %q vs %q", fpHist1, fpHist2)
	}

	// Setting any new Phase 9 field must change the fingerprint deterministically.
	withNewField := histReq
	withNewField.Evaluation = types.CloneAlternativeEvaluation(histReq.Evaluation)
	withNewField.Evaluation.MigrationPlan = "Zero downtime rollout"
	fpWithMigration := computeDecideRequestFingerprint(withNewField)
	if fpWithMigration == fpHist1 {
		t.Fatalf("populating MigrationPlan must change computeDecideRequestFingerprint")
	}

	withNewScore := histReq
	withNewScore.Evaluation = types.CloneAlternativeEvaluation(histReq.Evaluation)
	withNewScore.Evaluation.Dimensions.Reversibility = 5
	if computeDecideRequestFingerprint(withNewScore) == fpHist1 {
		t.Fatalf("populating Reversibility score must change computeDecideRequestFingerprint")
	}

	// Verify digest integrity of the persisted DecisionRecord via reload.
	reloaded, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: decResp.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide get: %v", err)
	}
	if !reflect.DeepEqual(reloaded.Decision.AcceptedRecommendationReasons, decResp.Decision.AcceptedRecommendationReasons) {
		t.Fatalf("reloaded AcceptedRecommendationReasons mismatch: got %+v want %+v",
			reloaded.Decision.AcceptedRecommendationReasons, decResp.Decision.AcceptedRecommendationReasons)
	}
}

func TestPhase9ResolveImproveModeConflictFirstPrecedence(t *testing.T) {
	cfgDefaultOn := config.DefaultConfig()
	cfgDefaultOn.Defaults.DeepImproveDefault = true
	cfgDefaultOff := config.DefaultConfig()
	cfgDefaultOff.Defaults.DeepImproveDefault = false

	// 1. Conflicting flags fail validation first.
	if _, err := ResolveImproveMode(transport.ProjectRequest{Action: "improve", DeepMode: true, DisableModel: true}, cfgDefaultOn); err == nil {
		t.Fatalf("expected conflict error for deep_mode=true + disable_model=true")
	}
	if _, err := ResolveImproveMode(transport.ProjectRequest{Action: "improve", UseModel: true, DisableModel: true}, cfgDefaultOn); err == nil {
		t.Fatalf("expected conflict error for use_model=true + disable_model=true")
	}

	// 2. Explicit caller disable overrides defaults.deep_improve_default=true.
	useModelFalse := transport.ProjectRequest{Action: "improve"}
	useModelFalse.SetUseModelExplicitFalse()
	for _, tc := range []struct {
		name string
		req  transport.ProjectRequest
	}{
		{"disable_model", transport.ProjectRequest{Action: "improve", DisableModel: true}},
		{"use_model_false", useModelFalse},
		{"adaptive_false", transport.ProjectRequest{Action: "improve", AdaptiveReasoning: boolPtr(false)}},
	} {
		res, err := ResolveImproveMode(tc.req, cfgDefaultOn)
		if err != nil {
			t.Fatalf("%s unexpected err: %v", tc.name, err)
		}
		if res.Enabled || res.SkipReason != "disabled_by_caller" {
			t.Fatalf("%s expected Enabled=false/disabled_by_caller, got %+v", tc.name, res)
		}
	}

	// 3. Explicit deep_mode=false overrides defaults.deep_improve_default=true.
	deepFalse := transport.ProjectRequest{Action: "improve"}
	deepFalse.SetDeepMode(false)
	res, err := ResolveImproveMode(deepFalse, cfgDefaultOn)
	if err != nil {
		t.Fatalf("deep_mode=false err: %v", err)
	}
	if res.Enabled || res.SkipReason != "deep_mode_disabled" {
		t.Fatalf("deep_mode=false must disable deep improve even with operator default, got %+v", res)
	}

	// 4. Explicit deep_mode=true enables Deep Improvement.
	deepTrue := transport.ProjectRequest{Action: "improve"}
	deepTrue.SetDeepMode(true)
	res, err = ResolveImproveMode(deepTrue, cfgDefaultOff)
	if err != nil || !res.Enabled || !res.ExplicitDeep || res.TriggerMode != "explicit_model" {
		t.Fatalf("deep_mode=true unexpected resolution: %+v err=%v", res, err)
	}

	// 5. Preserved affirmative aliases when deep_mode omitted.
	res, err = ResolveImproveMode(transport.ProjectRequest{Action: "improve", UseModel: true}, cfgDefaultOff)
	if err != nil || !res.Enabled || res.TriggerMode != "explicit_model" {
		t.Fatalf("use_model=true alias failed: %+v err=%v", res, err)
	}
	res, err = ResolveImproveMode(transport.ProjectRequest{Action: "improve", AdaptiveReasoning: boolPtr(true)}, cfgDefaultOff)
	if err != nil || !res.Enabled || res.TriggerMode != "adaptive" {
		t.Fatalf("adaptive_reasoning=true alias failed: %+v err=%v", res, err)
	}

	// 6. Operator opt-in defaults.deep_improve_default=true.
	res, err = ResolveImproveMode(transport.ProjectRequest{Action: "improve"}, cfgDefaultOn)
	if err != nil || !res.Enabled || !res.ExplicitDeep || res.TriggerMode != "operator_default" {
		t.Fatalf("operator defaults.deep_improve_default=true failed: %+v err=%v", res, err)
	}

	// 7. Default static-only when neither caller nor operator opts in.
	res, err = ResolveImproveMode(transport.ProjectRequest{Action: "improve"}, cfgDefaultOff)
	if err != nil || res.Enabled || res.SkipReason != "static_continuous_improvement_scan" {
		t.Fatalf("default improve should stay static-only: %+v err=%v", res, err)
	}

	// End-to-end check: defaults.deep_improve_default=true runs Deep Improvement and deep_mode=false overrides it to 0 HTTP calls.
	ws := setupPhase8ImproveWorkspace(t)
	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), "Primary Adjudication") {
			writeChatJSONResponse(w, map[string]any{
				"adjudications": []map[string]any{{
					"proposal_id":           "p_op_1",
					"disposition":           "accepted",
					"rationale":             "Verified release missing in pkg/orders/cancel.go:11-18.",
					"evidence_refs":         []string{"pkg/orders/cancel.go:11-18"},
					"recommendation_bucket": "valuable_improvement",
				}},
			})
			return
		}
		writeChatJSONResponse(w, map[string]any{
			"proposals": []map[string]any{{
				"id":                    "p_op_1",
				"title":                 "Release lease during order cancellation",
				"perspective":           "reliability",
				"recommendation_bucket": "valuable_improvement",
				"problem":               "CancelOrder ignores lm",
				"why_worth_handling":    "Prevents lease leak",
				"impact_scope":          "pkg/orders/cancel.go",
				"recommended_solution":  "Invoke lm.Release(o.ID) in CancelOrder.",
				"alternatives":          []string{"Background lease reaper"},
				"estimated_cost":        "low",
				"potential_side_effects": []string{"Handle nil lm"},
				"verification_method":   "go test ./pkg/orders",
				"evidence_refs":         []string{"pkg/orders/cancel.go:11-18"},
				"epistemic_tier":        "INFERRED",
				"confidence":            0.85,
			}},
		})
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase8MockDeepService(t, srv.URL, true, false)
	cfg.Defaults.DeepImproveDefault = true

	// Override with explicit deep_mode=false -> 0 HTTP calls, Static Only.
	optOutReq := transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws}
	optOutReq.SetDeepMode(false)
	optOutResp, err := svc.ProjectWithHost(context.Background(), optOutReq, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("deep_mode=false improve failed: %v", err)
	}
	if httpCalls.Load() != 0 || optOutResp.ReasoningStatus != types.ReasoningStatusStaticOnly {
		t.Fatalf("deep_mode=false must force Static Only with 0 calls, got calls=%d status=%s", httpCalls.Load(), optOutResp.ReasoningStatus)
	}

	// Omitted flags with defaults.deep_improve_default=true -> executes Deep Improvement!
	opResp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("operator default deep improve failed: %v", err)
	}
	if httpCalls.Load() == 0 || opResp.Improvement == nil || !opResp.Improvement.DeepModeExecuted {
		t.Fatalf("expected operator default deep improve execution, got calls=%d imp=%+v", httpCalls.Load(), opResp.Improvement)
	}
	if opResp.ReasoningStatus != types.ReasoningStatusDeepImprovement {
		t.Fatalf("expected Deep Improvement status, got %s (%s)", opResp.ReasoningStatus, opResp.ReasoningStatusExplanation)
	}
}

func TestPhase9ReasoningExecutionStatusAllSevenStates(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	assertStatusOnAllSurfaces := func(t *testing.T, label string, resp *transport.ProjectResponse, want types.ReasoningExecutionStatus, requireDevSummary bool) {
		t.Helper()
		if resp == nil {
			t.Fatalf("%s: nil response", label)
		}
		if resp.ReasoningStatus != want || resp.ReasoningStatusLabel != want.Label() || strings.TrimSpace(resp.ReasoningStatusExplanation) == "" {
			t.Fatalf("%s: top-level got (%q, %q, %q), want (%q, %q, non-empty)",
				label, resp.ReasoningStatus, resp.ReasoningStatusLabel, resp.ReasoningStatusExplanation, want, want.Label())
		}
		if requireDevSummary && resp.DeveloperSummary == nil {
			t.Fatalf("%s: expected non-nil DeveloperSummary", label)
		}
		if resp.DeveloperSummary != nil {
			if resp.DeveloperSummary.ReasoningStatus != want || resp.DeveloperSummary.ReasoningStatusLabel != want.Label() || strings.TrimSpace(resp.DeveloperSummary.ReasoningStatusExplanation) == "" {
				t.Fatalf("%s: DeveloperSummary mismatch: got (%q, %q, %q), want %q",
					label, resp.DeveloperSummary.ReasoningStatus, resp.DeveloperSummary.ReasoningStatusLabel, resp.DeveloperSummary.ReasoningStatusExplanation, want)
			}
		}
		if resp.ModelReasoning != nil {
			if resp.ModelReasoning.ReasoningStatus != want || resp.ModelReasoning.ReasoningStatusLabel != want.Label() {
				t.Fatalf("%s: ModelReasoning mismatch: got (%q, %q), want %q",
					label, resp.ModelReasoning.ReasoningStatus, resp.ModelReasoning.ReasoningStatusLabel, want)
			}
		}
		if resp.Improvement != nil {
			if resp.Improvement.ReasoningStatus != want || resp.Improvement.ReasoningStatusLabel != want.Label() {
				t.Fatalf("%s: Improvement mismatch: got (%q, %q), want %q",
					label, resp.Improvement.ReasoningStatus, resp.Improvement.ReasoningStatusLabel, want)
			}
		}
	}

	// Shared mock server with configurable behavior per test phase.
	var mode atomic.Int32 // 0=ok, 1=secondary_500, 2=all_500
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		joined := string(raw)
		m := mode.Load()
		if m == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"upstream down"}}`))
			return
		}
		if m == 1 && strings.Contains(joined, "gpt-5.4") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"secondary provider failed"}}`))
			return
		}
		if strings.Contains(joined, "Primary Adjudication") {
			writeChatJSONResponse(w, map[string]any{
				"adjudications": []map[string]any{{
					"proposal_id":           "p_deep_1",
					"disposition":           "accepted",
					"rationale":             "Verified missing lease release at pkg/orders/cancel.go:11-18.",
					"evidence_refs":         []string{"pkg/orders/cancel.go:11-18"},
					"recommendation_bucket": "valuable_improvement",
				}},
			})
			return
		}
		if strings.Contains(joined, "Cross-Model Discussion") {
			writeChatJSONResponse(w, map[string]any{"no_novelty": true, "disagreements": []any{}, "refined_proposals": []any{}})
			return
		}
		if strings.Contains(joined, "Bounded Evidence Rebuttal") {
			writeChatJSONResponse(w, map[string]any{"rebuttals": []any{}})
			return
		}
		if strings.Contains(joined, `"proposals"`) || strings.Contains(joined, "Deep Improvement") {
			id := "p_deep_1"
			title := "Release lease during CancelOrder"
			if strings.Contains(joined, "gpt-5.4") {
				id = "p_deep_2"
				title = "Add unit tests for leases.Manager.Release"
			}
			writeChatJSONResponse(w, map[string]any{
				"proposals": []map[string]any{{
					"id":                     id,
					"title":                  title,
					"perspective":            "reliability",
					"recommendation_bucket":  "valuable_improvement",
					"problem":                "CancelOrder ignores lm",
					"why_worth_handling":     "Avoids leaked leases",
					"impact_scope":           "pkg/orders/cancel.go",
					"recommended_solution":   "Call lm.Release(o.ID) when lm != nil.",
					"alternatives":           []string{"Lease TTL expiration"},
					"estimated_cost":         "low",
					"potential_side_effects": []string{"Handle release error"},
					"verification_method":    "go test ./pkg/orders",
					"evidence_refs":          []string{"pkg/orders/cancel.go:11-18"},
					"epistemic_tier":         "INFERRED",
					"confidence":             0.85,
				}},
			})
			return
		}
		// Discovery JSON payload.
		oppID := "disc_model_1"
		oppTitle := "Add lease release in CancelOrder"
		if strings.Contains(joined, "gpt-5.4") {
			oppID = "disc_model_2"
			oppTitle = "Cover leases.Manager.Release edge cases"
		}
		writeChatJSONResponse(w, map[string]any{
			"opportunities": []map[string]any{{
				"id":                   oppID,
				"title":                oppTitle,
				"perspective":          "reliability",
				"what_is_missing":      "CancelOrder discards lm",
				"why_it_matters":       "Active lease remains locked",
				"recommended_solution": "Call lm.Release(o.ID) inside CancelOrder.",
				"evidence_refs":        []string{"pkg/orders/cancel.go:11"},
				"epistemic_tier":       "INFERRED",
				"user_value":           4,
				"engineering_impact":   4,
				"implementation_cost":  2,
				"technical_risk":       1,
				"confidence":           0.85,
			}},
		})
	}))
	defer srv.Close()

	// 1. Static Only across sync, query, invalidate, and default improve.
	svc2, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	syncResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{Action: transport.ProjectActionSync, WorkspacePath: ws}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	assertStatusOnAllSurfaces(t, "sync", syncResp, types.ReasoningStatusStaticOnly, false)

	queryResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryBlastRadius,
		TargetPaths:   []string{"pkg/orders/cancel.go"},
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	assertStatusOnAllSurfaces(t, "query", queryResp, types.ReasoningStatusStaticOnly, false)

	invResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{Action: transport.ProjectActionInvalidate, WorkspacePath: ws}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("invalidate: %v", err)
	}
	assertStatusOnAllSurfaces(t, "invalidate", invResp, types.ReasoningStatusStaticOnly, false)

	staticImproveResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("default improve: %v", err)
	}
	assertStatusOnAllSurfaces(t, "default_improve", staticImproveResp, types.ReasoningStatusStaticOnly, true)
	if !strings.Contains(staticImproveResp.ReasoningStatusExplanation, "deep_mode=true") {
		t.Fatalf("expected Static Only explanation to explain how to enable Deep Improvement, got %q", staticImproveResp.ReasoningStatusExplanation)
	}

	// 2. Single Model (1 configured model on discover with use_model=true).
	svc1, cfg1, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	cfg1.Models = cfg1.Models[:1]
	singleResp, err := svc1.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		UseModel:      true,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("single model discover: %v", err)
	}
	assertStatusOnAllSurfaces(t, "single_model", singleResp, types.ReasoningStatusSingleModel, true)

	// 3. Multi-Model (2 distinct model families on discover with reasoning_depth=deep).
	multiResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		UseModel:       true,
		ReasoningDepth: types.WorkflowDepthDeep,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("multi model discover: %v", err)
	}
	assertStatusOnAllSurfaces(t, "multi_model", multiResp, types.ReasoningStatusMultiModel, true)

	// 4. Deep Improvement (all stages succeed cleanly).
	deepResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("deep improve: %v", err)
	}
	assertStatusOnAllSurfaces(t, "deep_improvement", deepResp, types.ReasoningStatusDeepImprovement, true)

	// 5a. Degraded (partial provider failure on discover: primary succeeds, secondary returns 500).
	mode.Store(1)
	svcDegDisc, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	degDiscResp, err := svcDegDisc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		UseModel:       true,
		ReasoningDepth: types.WorkflowDepthDeep,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("degraded discover: %v", err)
	}
	assertStatusOnAllSurfaces(t, "degraded_discover", degDiscResp, types.ReasoningStatusDegraded, true)
	if !strings.Contains(strings.ToLower(degDiscResp.ReasoningStatusExplanation), "secondary") {
		t.Fatalf("expected Degraded explanation to name secondary cause, got %q", degDiscResp.ReasoningStatusExplanation)
	}

	// 5b. Degraded with overlapping partial + budget exhaustion precedence (real end-to-end!):
	//     primary_analysis SUCCEEDS ($0.50), then peer_analysis/adjudication hit budget exhaustion ($0.60 cap) ->
	//     MUST classify as Degraded (NOT Budget Exhausted!) and explicitly name budget exhaustion as the cause.
	mode.Store(0)
	svcPartialBudget, cfgPartialBudget, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	for i := range cfgPartialBudget.Models {
		cfgPartialBudget.Models[i].Pricing = &types.ModelPricing{FixedPerCallUSD: 0.50}
	}
	partialBudgetResp, err := svcPartialBudget.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		CostBudgetUSD: 0.60,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("partial budget improve: %v", err)
	}
	assertStatusOnAllSurfaces(t, "degraded_partial_budget", partialBudgetResp, types.ReasoningStatusDegraded, true)
	if !strings.Contains(strings.ToLower(partialBudgetResp.ReasoningStatusExplanation), "budget") {
		t.Fatalf("expected partial+budget Degraded explanation to explicitly name budget cause, got %q", partialBudgetResp.ReasoningStatusExplanation)
	}

	// 6. Provider Unavailable (all providers fail -> 0 stages succeeded).
	mode.Store(2)
	svcUnavail, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	unavailResp, err := svcUnavail.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("provider unavailable improve: %v", err)
	}
	assertStatusOnAllSurfaces(t, "provider_unavailable", unavailResp, types.ReasoningStatusProviderUnavailable, true)

	// 7. Budget Exhausted (0 stages succeeded because tiny budget fails preflight).
	mode.Store(0)
	svcBudget, cfgBudget, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	for i := range cfgBudget.Models {
		cfgBudget.Models[i].Pricing = &types.ModelPricing{FixedPerCallUSD: 0.50}
	}
	budgetResp, err := svcBudget.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		CostBudgetUSD: 0.10,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("budget exhausted improve: %v", err)
	}
	assertStatusOnAllSurfaces(t, "budget_exhausted", budgetResp, types.ReasoningStatusBudgetExhausted, true)
}

func TestPhase9SinglePointInvalidFocusGuard(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		writeChatJSONResponse(w, map[string]any{"proposals": []any{}, "opportunities": []any{}})
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase8MockDeepService(t, srv.URL, false, true)
	cfg.Defaults.DeepImproveDefault = true

	// Positive control: omitted focus_paths (FocusPaths: nil) scans workspace normally.
	posResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:       transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		DisableModel: true,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("positive control understand failed: %v", err)
	}
	if posResp.Understanding == nil || len(posResp.Understanding.Modules) == 0 {
		t.Fatalf("omitted focus_paths should scan workspace modules normally, got %+v", posResp.Understanding)
	}
	if posResp.Understanding.BusinessWorkflows != nil && posResp.Understanding.BusinessWorkflows.ScanCoverage != nil &&
		posResp.Understanding.BusinessWorkflows.ScanCoverage.FocusInvalidOrEmpty {
		t.Fatalf("omitted focus_paths must NOT set FocusInvalidOrEmpty=true")
	}

	// Negative cases: explicit empty, blank, denied-only, traversal-only MUST short-circuit across
	// understand, discover, impact, and improve with 0 HTTP calls and 0 workspace broadening!
	invalidInputs := []struct {
		name  string
		paths []string
	}{
		{"explicit_empty", []string{}},
		{"blank_entries", []string{"", "   "}},
		{"sensitive_only", []string{".env"}},
		{"traversal_only", []string{"../outside/file.go"}},
	}
	for _, inp := range invalidInputs {
		for _, action := range []string{
			transport.ProjectActionUnderstand,
			transport.ProjectActionDiscover,
			transport.ProjectActionImpact,
			transport.ProjectActionImprove,
		} {
			t.Run(action+"_"+inp.name, func(t *testing.T) {
				beforeCalls := httpCalls.Load()
				req := transport.ProjectRequest{
					Action:         action,
					WorkspacePath:  ws,
					FocusPaths:     inp.paths,
					FocusSpecified: true,
					TaskType:       types.TaskArchitectureReview,
					Objective:      "Audit scoped paths",
				}
				switch action {
				case transport.ProjectActionImprove:
					req.DeepMode = true
				case transport.ProjectActionImpact:
					req.TargetPaths = []string{"pkg/orders/cancel.go"} // Must NOT fall back to TargetPaths!
					req.UseModel = true
				default:
					req.UseModel = true
				}
				resp, err := svc.ProjectWithHost(ctx, req, "anthropic-host", nil)
				if err != nil {
					t.Fatalf("%s/%s unexpected err: %v", action, inp.name, err)
				}
				if gotCalls := httpCalls.Load() - beforeCalls; gotCalls != 0 {
					t.Fatalf("%s/%s must make 0 model calls on invalid/empty focus, made %d", action, inp.name, gotCalls)
				}
				if resp.ReasoningStatus != types.ReasoningStatusStaticOnly {
					t.Fatalf("%s/%s expected Static Only status, got %s", action, inp.name, resp.ReasoningStatus)
				}
				if resp.DeveloperSummary == nil || resp.DeveloperSummary.ReasoningStatus != types.ReasoningStatusStaticOnly {
					t.Fatalf("%s/%s expected populated DeveloperSummary with Static Only", action, inp.name)
				}
				if resp.WorkflowPlan != nil {
					t.Fatalf("%s/%s must short-circuit BEFORE adaptive planning, got WorkflowPlan=%+v", action, inp.name, resp.WorkflowPlan)
				}
				if action == transport.ProjectActionUnderstand {
					if resp.Understanding == nil || resp.Understanding.BusinessWorkflows == nil ||
						!resp.Understanding.BusinessWorkflows.CoverageIncomplete ||
						resp.Understanding.BusinessWorkflows.ScanCoverage == nil ||
						!resp.Understanding.BusinessWorkflows.ScanCoverage.FocusInvalidOrEmpty {
						t.Fatalf("understand/%s expected CoverageIncomplete & FocusInvalidOrEmpty=true, got %+v", inp.name, resp.Understanding)
					}
				}
				if action == transport.ProjectActionDiscover && (len(resp.Opportunities) != 0 || len(resp.EvolutionRisks) != 0) {
					t.Fatalf("discover/%s must return 0 opportunities/risks, got %d/%d", inp.name, len(resp.Opportunities), len(resp.EvolutionRisks))
				}
				if action == transport.ProjectActionImprove && (resp.Improvement == nil || resp.Improvement.DeepModeExecuted || len(resp.Improvement.Items) != 0) {
					t.Fatalf("improve/%s must return 0 items and DeepModeExecuted=false, got %+v", inp.name, resp.Improvement)
				}
			})
		}
	}
}

func TestPhase9DeepImproveAdjudicationDeferredDedupAndDirectRejectionSuppression(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	// Part A & B: Canonical ProposalID collision handling + adjudicated "deferred" & "rejected" routed out of modelItems
	// and recorded in FilteredOpportunities.
	var mu sync.Mutex
	var adjudicationPromptSeen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		joined := string(raw)

		switch {
		case strings.Contains(joined, "Primary Adjudication"):
			mu.Lock()
			adjudicationPromptSeen = joined
			mu.Unlock()
			writeChatJSONResponse(w, map[string]any{
				"adjudications": []map[string]any{
					{
						"proposal_id":           "p_shared",
						"title":                 "Release lease during CancelOrder",
						"disposition":           "accepted",
						"rationale":             "Confirmed missing lease release in pkg/orders/cancel.go:10-16.",
						"evidence_refs":         []string{"pkg/orders/cancel.go:10-16"},
						"recommendation_bucket": "valuable_improvement",
					},
					{
						"proposal_id":           "p_shared:peer",
						"title":                 "Add lease nil-guard metric",
						"disposition":           "deferred",
						"rationale":             "Wait until metrics subsystem exists in pkg/leases/lease.go:7-13.",
						"evidence_refs":         []string{"pkg/leases/lease.go:7-13"},
						"recommendation_bucket": "product_opportunity",
					},
					{
						"proposal_id":           "p_reject_me",
						"title":                 "Rewrite banner renderer with template engine",
						"disposition":           "rejected",
						"rationale":             "Over-engineered for static string in internal/cli/render.go:3-5.",
						"evidence_refs":         []string{"internal/cli/render.go:3-5"},
						"recommendation_bucket": "speculative_idea",
					},
				},
			})
		case strings.Contains(joined, "Cross-Model Discussion"):
			writeChatJSONResponse(w, map[string]any{"no_novelty": true, "disagreements": []any{}, "refined_proposals": []any{}})
		case strings.Contains(joined, "gpt-5.4"):
			// Peer reuses ID "p_shared" with DIFFERENT content AND also emits an exact duplicate of primary's p_shared!
			peerProp := validDeepProposalJSON("p_shared", "Add lease nil-guard metric", "pkg/leases/lease.go:7-13", "product_opportunity")
			peerProp["impact_scope"] = "pkg/leases/lease.go"
			peerProp["recommended_solution"] = "Emit metric when Release receives empty id."
			peerProp["simpler_alternative"] = "Return sentinel error instead of adding telemetry."
			dupProp := validDeepProposalJSON("p_dup_exact", "Release lease during CancelOrder", "pkg/orders/cancel.go:10-16", "valuable_improvement")
			writeChatJSONResponse(w, map[string]any{
				"proposals": []any{peerProp, dupProp},
			})
		default:
			primProp := validDeepProposalJSON("p_shared", "Release lease during CancelOrder", "pkg/orders/cancel.go:10-16", "valuable_improvement")
			rejProp := validDeepProposalJSON("p_reject_me", "Rewrite banner renderer with template engine", "internal/cli/render.go:3-5", "valuable_improvement")
			rejProp["impact_scope"] = "internal/cli/render.go"
			rejProp["recommended_solution"] = "Introduce template engine for RenderBanner."
			writeChatJSONResponse(w, map[string]any{
				"proposals": []any{primProp, rejProp},
			})
		}
	}))
	defer srv.Close()

	svc, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	deepResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("deep improve: %v", err)
	}
	imp := deepResp.Improvement
	if imp == nil || !imp.DeepModeExecuted {
		t.Fatalf("expected DeepModeExecuted=true, got %+v", imp)
	}
	mu.Lock()
	seenAdjPrompt := adjudicationPromptSeen
	mu.Unlock()
	if !strings.Contains(seenAdjPrompt, "p_shared:peer") {
		t.Fatalf("expected collision-disambiguated canonical ID p_shared:peer in adjudication prompt, got:\n%s", seenAdjPrompt)
	}
	if strings.Contains(seenAdjPrompt, "p_dup_exact") {
		t.Fatalf("expected exact content duplicate p_dup_exact to be collapsed before adjudication")
	}

	itemIDs := map[string]bool{}
	for _, it := range imp.Items {
		itemIDs[it.ID] = true
	}
	if !itemIDs["p_shared"] {
		t.Fatalf("expected accepted proposal p_shared in final Items, got %+v", imp.Items)
	}
	if itemIDs["p_shared:peer"] {
		t.Fatalf("adjudicated deferred proposal p_shared:peer MUST be excluded from active Items")
	}
	if itemIDs["p_reject_me"] {
		t.Fatalf("adjudicated rejected proposal p_reject_me MUST be excluded from active Items")
	}

	filteredByID := map[string]types.FilteredOpportunityDecision{}
	for _, f := range imp.FilteredOpportunities {
		filteredByID[f.ID] = f
	}
	if def, ok := filteredByID["p_shared:peer"]; !ok || def.Disposition != "deferred" || !strings.Contains(strings.Join(def.ReasonCodes, ","), "primary_adjudication_deferred") || def.Rationale == "" {
		t.Fatalf("expected deferred proposal in FilteredOpportunities with disposition/reason_code/rationale, got %+v", imp.FilteredOpportunities)
	}
	if rej, ok := filteredByID["p_reject_me"]; !ok || rej.Disposition != "rejected" || !strings.Contains(strings.Join(rej.ReasonCodes, ","), "primary_adjudication_rejected") || rej.Rationale == "" {
		t.Fatalf("expected rejected proposal in FilteredOpportunities with disposition/reason_code/rationale, got %+v", imp.FilteredOpportunities)
	}

	// Part C: Direct cross-session item rejection suppression until live code actually changes!
	// Seed 2 historical audit sessions with findings on pkg/orders/cancel.go -> produces direct cross-session repeated_defect item.
	now := time.Now().UTC()
	for _, aid := range []string{"aud_rep_1", "aud_rep_2"} {
		sess := &persistence.Session{
			AuditID:       aid,
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: ws,
			Status:        types.JobCompleted,
			LatestVerdict: types.VerdictFail,
			TotalRounds:   1,
			ReviewerOrder: []string{"revA"},
			CreatedAt:     now,
			UpdatedAt:     now,
			Reviewers: map[string]*persistence.ReviewerState{
				"revA": {
					Model: types.ModelConfig{Alias: "revA"},
					LatestResult: &types.RoundResult{
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "F-1",
							Severity: types.SeverityHigh,
							Location: "pkg/orders/cancel.go:11",
							Summary:  "Missing lease cleanup on order cancellation",
							Status:   types.StatusOpen,
						}},
					},
				},
			},
		}
		if err := svc.store.Save(sess); err != nil {
			t.Fatalf("save %s: %v", aid, err)
		}
		if _, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: aid}); err != nil {
			t.Fatalf("ingest collab findings for %s: %v", aid, err)
		}
	}

	beforeRejResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("improve before rejection: %v", err)
	}
	var repItem *types.ImprovementItem
	for i := range beforeRejResp.Improvement.Items {
		if beforeRejResp.Improvement.Items[i].Category == "repeated_defect" {
			it := beforeRejResp.Improvement.Items[i]
			repItem = &it
			break
		}
	}
	if repItem == nil {
		t.Fatalf("expected direct cross-session repeated_defect item before rejection, got %+v", beforeRejResp.Improvement.Items)
	}

	// Record a verified REJECT decision against the exact solution-bound key of the repeated_defect item.
	rejKey := intel.RecommendationRejectionKey(discoveryOppFromImprovementItem(*repItem))
	if _, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              "aud_rep_1",
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Intentional deferral while lease manager API is frozen.",
		RejectedAlternatives: []string{rejKey},
		RejectedAlternativeReasons: map[string]string{
			rejKey: "Lease cleanup handled upstream by caller.",
		},
	}); err != nil {
		t.Fatalf("record rejection decision: %v", err)
	}

	// Re-run improve with unchanged code -> direct cross-session repeated_defect MUST be suppressed!
	afterRejResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("improve after rejection: %v", err)
	}
	for _, it := range afterRejResp.Improvement.Items {
		if it.ID == repItem.ID {
			t.Fatalf("unchanged rejected direct cross-session item %s must stay suppressed across sessions", repItem.ID)
		}
	}
	foundSup := false
	for _, s := range afterRejResp.SuppressedRecommendations {
		if s.OpportunityID == repItem.ID && s.Reason == "suppressed_by_verified_unchanged_rejection" {
			foundSup = true
			break
		}
	}
	if !foundSup {
		t.Fatalf("expected %s in SuppressedRecommendations, got %+v", repItem.ID, afterRejResp.SuppressedRecommendations)
	}

	// Mutate live code in pkg/orders/cancel.go -> rejection becomes stale and item MUST reopen with ReconsiderationJustified=true!
	cancelPath := filepath.Join(ws, "pkg", "orders", "cancel.go")
	origBytes, err := os.ReadFile(cancelPath)
	if err != nil {
		t.Fatalf("read cancel.go: %v", err)
	}
	if err := os.WriteFile(cancelPath, append(origBytes, []byte("\n// live contract change triggering reconsideration\n")...), 0o600); err != nil {
		t.Fatalf("mutate cancel.go: %v", err)
	}
	afterChangeResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("improve after code change: %v", err)
	}
	reopened := false
	for _, it := range afterChangeResp.Improvement.Items {
		if it.ID == repItem.ID && it.ReconsiderationJustified {
			reopened = true
			break
		}
	}
	if !reopened {
		t.Fatalf("expected direct cross-session item %s to reopen with ReconsiderationJustified=true after live code change, got items=%+v",
			repItem.ID, afterChangeResp.Improvement.Items)
	}
}

func TestPhase9F004RationaleOnlyDecisionBriefIncludesJudgmentComparison(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/p9f004\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n\nfunc Run() error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	cfg := config.DefaultConfig()
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	auditID := "aud_phase9_f004_rationale_only"
	seedPhase7AuditSession(t, svc, ws, auditID, "app.go:3")

	decResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept straightforward nil-check fix without separate competing proposals.",
	})
	if err != nil || decResp.Decision == nil || decResp.DecisionBrief == nil {
		t.Fatalf("Decide(record rationale-only): resp=%+v err=%v", decResp, err)
	}

	wantJudgmentDims := []string{
		"existing_alternatives",
		"simplicity",
		"long_term_complexity",
		"operational_cost",
		"user_impact",
		"compatibility",
		"migration_requirements",
		"reversibility",
		"evidence_and_uncertainty",
	}

	verifyBrief := func(label string, brief *types.DecisionBrief) {
		t.Helper()
		if brief == nil {
			t.Fatalf("%s: nil DecisionBrief", label)
		}
		if len(brief.AlternativesEvaluated) != 0 {
			t.Fatalf("%s: expected 0 AlternativesEvaluated for rationale-only decision, got %d", label, len(brief.AlternativesEvaluated))
		}
		if len(brief.TradeoffComparison) != 9 {
			t.Fatalf("%s: expected 9 TradeoffComparison rows, got %d", label, len(brief.TradeoffComparison))
		}
		if len(brief.JudgmentComparison) != len(wantJudgmentDims) {
			t.Fatalf("%s: F-004 violation: expected 9 JudgmentComparison rows for rationale-only DecisionBrief, got %d: %+v",
				label, len(brief.JudgmentComparison), brief.JudgmentComparison)
		}
		for i, wantDim := range wantJudgmentDims {
			row := brief.JudgmentComparison[i]
			if row.Dimension != wantDim {
				t.Fatalf("%s: JudgmentComparison[%d].Dimension = %q, want %q", label, i, row.Dimension, wantDim)
			}
			if row.LeadingProposalID != "" || len(row.ScoresByProposal) != 0 {
				t.Fatalf("%s: expected unscored row for %s, got %+v", label, wantDim, row)
			}
			if wantDim == "existing_alternatives" {
				if row.TradeoffNote != "unscored (no existing alternatives recorded)" {
					t.Fatalf("%s: unexpected existing_alternatives TradeoffNote %q", label, row.TradeoffNote)
				}
			} else if row.TradeoffNote != "not scored" {
				t.Fatalf("%s: expected TradeoffNote %q for %s, got %q", label, "not scored", wantDim, row.TradeoffNote)
			}
		}
	}

	verifyBrief("record", decResp.DecisionBrief)

	getResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: decResp.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide(get rationale-only): %v", err)
	}
	verifyBrief("get", getResp.DecisionBrief)
}
