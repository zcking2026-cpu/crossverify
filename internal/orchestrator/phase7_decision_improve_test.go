package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func seedPhase7AuditSession(t *testing.T, svc *Service, ws, auditID string, findingLoc string) {
	t.Helper()
	now := time.Now().UTC()
	sess := &persistence.Session{
		AuditID:        auditID,
		AuditType:      types.AuditCodeDelivery,
		WorkspacePath:  ws,
		Status:         types.JobCompleted,
		LatestVerdict:  types.VerdictFail,
		TotalRounds:    1,
		ReviewerOrder:  []string{"revA"},
		CreatedAt:      now,
		UpdatedAt:      now,
		Reviewers: map[string]*persistence.ReviewerState{
			"revA": {
				Model: types.ModelConfig{Alias: "revA"},
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Findings: []types.Finding{
						{
							ID:       "F-1",
							Severity: types.SeverityHigh,
							Location: findingLoc,
							Summary:  "Missing unit test coverage and error guard in handler",
							Status:   types.StatusOpen,
						},
					},
				},
			},
		},
	}
	if err := svc.store.Save(sess); err != nil {
		t.Fatalf("save session %s: %v", auditID, err)
	}
}

func TestPhase7DecisionBriefProposalDispositionsFeedbackAndImproveScan(t *testing.T) {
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
	mustWrite("go.mod", "module example.com/orders\n\ngo 1.22\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")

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

	auditID := "aud_phase7_dec_1"
	seedPhase7AuditSession(t, svc, ws, auditID, "orders/handler.go:3")

	// 1. Start a discussion thread with Option A proposal, then counter with Option B proposal (both carrying 10-dimension evaluations).
	startResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Order handler design alternatives",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option A: Validate inline and add table tests",
			Summary:       "Keep handler concise with explicit validation and unit tests",
			Approach:      "inline input guard and table-driven tests in orders/handler.go",
			AffectedFiles: []string{"orders/handler.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  5,
					UserExperience:          4,
					Complexity:              2,
					Maintainability:         5,
					Performance:             5,
					Reliability:             5,
					Compatibility:           5,
					Extensibility:           4,
					ImplementationCost:      1,
					LongTermOperationalCost: 1,
				},
				SupportingEvidence:      []string{"orders/handler.go:3"},
				Advantages:              []string{"zero extra abstraction", "fast local tests"},
				Disadvantages:           []string{"validation logic stays in package"},
				HiddenDependencies:      []string{"none"},
				LongTermConsequences:    []string{"low maintenance cost"},
				Confidence:              0.9,
				UnresolvedUncertainties: []string{"future multi-currency rules"},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	threadID := startResp.Thread.ID
	p1ID := startResp.Proposals[0].ID

	p2Resp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: threadID,
		Stance:   "COUNTER",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option B: Full microservice split",
			Summary:       "Extract orders into a separate gRPC daemon",
			Approach:      "dedicated gRPC service boundary with external schema registry",
			AffectedFiles: []string{"orders/handler.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  4,
					Complexity:              5,
					ImplementationCost:      5,
					LongTermOperationalCost: 5,
				},
				Advantages:           []string{"independent deployment"},
				Disadvantages:        []string{"high operational overhead"},
				LongTermConsequences: []string{"distributed transaction complexity"},
				Confidence:           0.7,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss respond p2: %v", err)
	}
	var p2ID string
	for _, p := range p2Resp.Proposals {
		if p.ID != p1ID {
			p2ID = p.ID
		}
	}
	if p2ID == "" {
		t.Fatalf("expected second proposal ID")
	}

	sumResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:   "summarize",
		AuditID:  auditID,
		ThreadID: threadID,
	}, nil)
	if err != nil {
		t.Fatalf("Discuss summarize: %v", err)
	}
	if sumResp.DecisionBrief == nil || sumResp.DecisionBrief.DecisionAuthority != "host_or_human_only" {
		t.Fatalf("expected DecisionBrief with DecisionAuthority=host_or_human_only, got %+v", sumResp.DecisionBrief)
	}
	if len(sumResp.DecisionBrief.AlternativesEvaluated) != 2 {
		t.Fatalf("expected 2 evaluated alternatives in DecisionBrief, got %d", len(sumResp.DecisionBrief.AlternativesEvaluated))
	}

	// 2. PARTIAL_ACCEPT WITHOUT proposal_dispositions must NOT guess proposal statuses and MUST warn (F-006).
	partialNoMap, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		Outcome:     types.DecisionPartialAccept,
		Rationale:   "Partial decision before assigning explicit per-proposal dispositions.",
	})
	if err != nil {
		t.Fatalf("Decide partial without map: %v", err)
	}
	foundPartialWarn := false
	for _, w := range partialNoMap.Warnings {
		if strings.Contains(w, "PARTIAL_ACCEPT") {
			foundPartialWarn = true
		}
	}
	if !foundPartialWarn {
		t.Fatalf("expected PARTIAL_ACCEPT no-guess warning, got %v", partialNoMap.Warnings)
	}
	csAfterNoMap, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load: %v", err)
	}
	for _, p := range csAfterNoMap.Proposals {
		if p.Status != "PROPOSED" {
			t.Fatalf("expected proposal %s to stay PROPOSED without explicit map, got %s", p.ID, p.Status)
		}
	}

	// 3. PARTIAL_ACCEPT WITH explicit proposal_dispositions synchronizes statuses + captures v2 snapshot & contract baseline.
	decResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ThreadID:    threadID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
			p2ID: "REJECTED",
		},
		Outcome:              types.DecisionPartialAccept,
		Rationale:            "Accept Option A inline validation and reject Option B split.",
		RejectedAlternatives: []string{"Option B microservice split"},
		SupersedesDecisionID: partialNoMap.Decision.ID,
		IdempotencyKey:       "dec_phase7_key_1",
	})
	if err != nil {
		t.Fatalf("Decide partial with explicit dispositions: %v", err)
	}
	if decResp.Decision == nil || decResp.Decision.SnapshotFormat != "workspace_fingerprint_v2" {
		t.Fatalf("expected workspace_fingerprint_v2 on recorded decision, got %+v", decResp.Decision)
	}
	if len(decResp.Decision.ContractBaseline) == 0 || decResp.Decision.ContractBaseline[0].Path != "orders/handler.go" {
		t.Fatalf("expected ContractBaseline for orders/handler.go, got %+v", decResp.Decision.ContractBaseline)
	}
	if decResp.DecisionBrief == nil || decResp.DecisionBrief.DecisionAuthority != "host_or_human_only" {
		t.Fatalf("expected host_or_human_only DecisionBrief on DecideResponse, got %+v", decResp.DecisionBrief)
	}
	if decResp.Freshness == nil || !decResp.Freshness.LiveCodeAuthoritative {
		t.Fatalf("expected LiveCodeAuthoritative freshness report, got %+v", decResp.Freshness)
	}
	csAfterMap, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load after explicit dispositions: %v", err)
	}
	for _, p := range csAfterMap.Proposals {
		if p.ID == p1ID && p.Status != "ACCEPTED" {
			t.Fatalf("expected p1 ACCEPTED, got %s", p.Status)
		}
		if p.ID == p2ID && p.Status != "REJECTED" {
			t.Fatalf("expected p2 REJECTED, got %s", p.Status)
		}
	}

	// Idempotent replay with same key must succeed with Replayed=true.
	replayResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ThreadID:    threadID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
			p2ID: "REJECTED",
		},
		Outcome:              types.DecisionPartialAccept,
		Rationale:            "Accept Option A inline validation and reject Option B split.",
		RejectedAlternatives: []string{"Option B microservice split"},
		SupersedesDecisionID: partialNoMap.Decision.ID,
		IdempotencyKey:       "dec_phase7_key_1",
	})
	if err != nil || !replayResp.Replayed {
		t.Fatalf("expected idempotent replay, err=%v replayed=%v", err, replayResp != nil && replayResp.Replayed)
	}

	// 4. First run discover to observe a concrete static opportunity on orders/handler.go,
	// then record a verified REJECT decision for it and verify suppression + live-edit reconsideration!
	discInitial, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	if len(discInitial.Opportunities) == 0 {
		t.Fatalf("expected at least 1 static discovery opportunity on untested orders module")
	}
	targetOpp := discInitial.Opportunities[0]

	auditRejID := "aud_phase7_rej_1"
	seedPhase7AuditSession(t, svc, ws, auditRejID, "orders/handler.go:3")
	_, err = svc.Decide(context.Background(), transport.DecideRequest{
		Action:               "record",
		AuditID:              auditRejID,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Defer/reject this static recommendation intentionally for current milestone.",
		RejectedAlternatives: []string{targetOpp.Title},
	})
	if err != nil {
		t.Fatalf("Decide reject for discovery feedback: %v", err)
	}

	// Unchanged workspace -> matching opportunity MUST be suppressed!
	discSuppressed, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after verified rejection: %v", err)
	}
	if len(discSuppressed.SuppressedRecommendations) == 0 {
		t.Fatalf("expected unchanged rejected recommendation %q to be suppressed", targetOpp.Title)
	}
	if discSuppressed.KnowledgeQuality == nil || discSuppressed.KnowledgeQuality.TotalDecisions < 2 {
		t.Fatalf("expected KnowledgeQuality with >=2 decisions, got %+v", discSuppressed.KnowledgeQuality)
	}

	// 5. Seed a rolled-back task in collab state to verify typed execution outcome projection (F-009),
	// then edit orders/handler.go -> rejection becomes stale -> reconsideration justified + improve scan surfaces all signals!
	_, err = svc.decide.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		now := time.Now().UTC()
		st.Tasks = append(st.Tasks, types.ImprovementTask{
			ID:               "tsk_rolled_back_1",
			AuditID:          auditID,
			Revision:         2,
			Title:            "Attempted refactor of orders handler",
			AffectedFiles:    []string{"orders/handler.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
			Status:           types.TaskInProgress,
			ExecutionHistory: []types.TaskExecutionAttempt{
				{
					AttemptID:    "exec_rb_1",
					TaskID:       "tsk_rolled_back_1",
					TaskRevision: 2,
					AutonomyMode: "collaborative",
					Status:       types.TaskExecRolledBack,
					StartedAt:    now.Add(-time.Minute),
					UpdatedAt:    now,
				},
			},
			CreatedAt: now.Add(-2 * time.Minute),
			UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed rolled-back task: %v", err)
	}

	// Edit orders/handler.go so ContractBaseline drifts!
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string, totalCents int) error {\n\treturn nil\n}\n")

	// verify_decide(action="list") must mark the decision stale against live code (LiveCodeAuthoritative=true).
	listRej, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:  "list",
		AuditID: auditRejID,
	})
	if err != nil {
		t.Fatalf("Decide list after edit: %v", err)
	}
	if listRej.Freshness == nil || len(listRej.Freshness.Entries) != 1 || !listRej.Freshness.Entries[0].ContractChanged {
		t.Fatalf("expected ContractChanged=true after live file edit, got %+v", listRej.Freshness)
	}

	// Discover after contract drift MUST NOT suppress the recommendation and MUST flag ReconsiderationJustified=true!
	discAfterEdit, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after edit: %v", err)
	}
	reconsidered := false
	for _, opp := range discAfterEdit.Opportunities {
		if opp.ReconsiderationJustified {
			reconsidered = true
			break
		}
	}
	if !reconsidered {
		t.Fatalf("expected ReconsiderationJustified=true on opportunity after governed contract edit, suppressed=%+v opps=%+v", discAfterEdit.SuppressedRecommendations, discAfterEdit.Opportunities)
	}

	// 6. verify_project(action="improve") must run read-only continuous improvement scan surfacing
	// rolled-back task (F-009), stale decisions, repeated defects, and DeveloperSummary!
	impResp, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project improve: %v", err)
	}
	if impResp.Improvement == nil || !impResp.Improvement.ReadOnly || !impResp.Improvement.AdvisoryOnly {
		t.Fatalf("expected read-only advisory ImprovementReport, got %+v", impResp.Improvement)
	}
	if impResp.KnowledgeQuality == nil || impResp.KnowledgeQuality.RolledBackTaskCount < 1 || impResp.KnowledgeQuality.StaleDecisionCount < 1 {
		t.Fatalf("expected KnowledgeQuality to report rolled-back task and stale decision, got %+v", impResp.KnowledgeQuality)
	}
	if impResp.DeveloperSummary == nil || impResp.DeveloperSummary.Understood == "" {
		t.Fatalf("expected DeveloperSummary on improve response, got %+v", impResp.DeveloperSummary)
	}
	foundRolledBack := false
	foundStaleDec := false
	for _, it := range impResp.Improvement.Items {
		if it.Category == "regressed_or_rolled_back_task" {
			foundRolledBack = true
		}
		if it.Category == "stale_decision" {
			foundStaleDec = true
		}
	}
	if !foundRolledBack || !foundStaleDec {
		t.Fatalf("expected rolled-back task and stale decision in ImprovementReport items, got %+v", impResp.Improvement.Items)
	}
}
